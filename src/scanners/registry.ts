import type {
  AssessmentProfile,
  ModuleSettingsValidationResult,
  PlannedScannerDescriptor,
  PluginApiDescriptor,
  RegisteredModuleMetadata,
  ResolveEnabledModulesOptions,
  ResolvedModuleSelection,
  ScannerConfigurationSchema,
  ScannerExecutionMode,
  ScannerPlugin,
  ScannerRiskLevel,
} from './types.ts';

const VALID_ID_PATTERN = /^[a-z][a-z0-9_]{1,63}$/;
const VALID_PROFILES = new Set<AssessmentProfile>(['passive', 'standard']);
const VALID_RISK_LEVELS = new Set<ScannerRiskLevel>(['Low', 'Medium', 'High']);
const VALID_EXECUTION_MODES = new Set<ScannerExecutionMode>([
  'passive',
  'active_safe',
  'static',
  'hybrid',
]);
const VALID_SCHEMA_TYPES = new Set(['boolean', 'number', 'string', 'enum', 'string_list']);
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export class ScannerRegistryError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'ScannerRegistryError';
    this.code = code;
  }
}

export class DuplicateScannerError extends ScannerRegistryError {
  constructor(id: string) {
    super('DUPLICATE_SCANNER_ID', `Scanner module '${id}' is already registered.`);
    this.name = 'DuplicateScannerError';
  }
}

export class InvalidScannerDefinitionError extends ScannerRegistryError {
  constructor(message: string) {
    super('INVALID_SCANNER_DEFINITION', message);
    this.name = 'InvalidScannerDefinitionError';
  }
}

export class EmptyScannerSelectionError extends ScannerRegistryError {
  constructor(
    message = 'At least one executable scanner module must be enabled before running an assessment.'
  ) {
    super('EMPTY_SCANNER_SELECTION', message);
    this.name = 'EmptyScannerSelectionError';
  }
}

export class InvalidModuleSettingsError extends ScannerRegistryError {
  readonly details: string[];
  readonly fieldErrors: Record<string, string[]>;
  readonly moduleId: string;

  constructor(
    moduleId: string,
    details: string[],
    fieldErrors: Record<string, string[]> = {}
  ) {
    super(
      'INVALID_MODULE_SETTINGS',
      `Invalid configuration for module '${moduleId}': ${details.join('; ')}`
    );
    this.name = 'InvalidModuleSettingsError';
    this.moduleId = moduleId;
    this.details = details;
    this.fieldErrors = fieldErrors;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function validateSchemaDefinition(
  moduleId: string,
  schema: unknown
): asserts schema is ScannerConfigurationSchema {
  if (!isPlainObject(schema)) {
    throw new InvalidScannerDefinitionError(
      `Scanner '${moduleId}' must define configurationSchema as a plain object.`
    );
  }
  for (const [fieldKey, fieldDef] of Object.entries(schema)) {
    if (FORBIDDEN_KEYS.has(fieldKey) || !fieldKey.trim()) {
      throw new InvalidScannerDefinitionError(
        `Scanner '${moduleId}' has an invalid configurationSchema key '${fieldKey}'.`
      );
    }
    if (!isPlainObject(fieldDef)) {
      throw new InvalidScannerDefinitionError(
        `Scanner '${moduleId}' configurationSchema field '${fieldKey}' must be an object.`
      );
    }
    if (!VALID_SCHEMA_TYPES.has(String(fieldDef.type))) {
      throw new InvalidScannerDefinitionError(
        `Scanner '${moduleId}' configurationSchema field '${fieldKey}' has unsupported type '${String(fieldDef.type)}'.`
      );
    }
    if (typeof fieldDef.description !== 'string' || !fieldDef.description.trim()) {
      throw new InvalidScannerDefinitionError(
        `Scanner '${moduleId}' configurationSchema field '${fieldKey}' must include a description.`
      );
    }
    if (fieldDef.type === 'enum') {
      if (!Array.isArray(fieldDef.enum) || fieldDef.enum.length === 0) {
        throw new InvalidScannerDefinitionError(
          `Scanner '${moduleId}' enum field '${fieldKey}' must specify a non-empty enum array.`
        );
      }
    }
    if (fieldDef.pattern !== undefined) {
      if (typeof fieldDef.pattern !== 'string') {
        throw new InvalidScannerDefinitionError(
          `Scanner '${moduleId}' field '${fieldKey}' pattern must be a regex string.`
        );
      }
      try {
        new RegExp(fieldDef.pattern);
      } catch {
        throw new InvalidScannerDefinitionError(
          `Scanner '${moduleId}' field '${fieldKey}' has an invalid regex pattern.`
        );
      }
    }
  }
}

function validateCommonDescriptor(
  descriptor: {
    id: unknown;
    name: unknown;
    description: unknown;
    category: unknown;
    version: unknown;
    enabledByDefault: unknown;
    passiveOnly: unknown;
    supportedProfiles: unknown;
    riskLevel: unknown;
    executionMode: unknown;
    configurationSchema: unknown;
  },
  requireExecute: boolean,
  executeFn?: unknown
): void {
  if (!descriptor || typeof descriptor !== 'object') {
    throw new InvalidScannerDefinitionError('Scanner definition must be an object.');
  }
  if (typeof descriptor.id !== 'string' || !VALID_ID_PATTERN.test(descriptor.id)) {
    throw new InvalidScannerDefinitionError(
      `Scanner id '${String(descriptor.id)}' must match ${VALID_ID_PATTERN.toString()}.`
    );
  }
  const id = descriptor.id;
  if (typeof descriptor.name !== 'string' || !descriptor.name.trim()) {
    throw new InvalidScannerDefinitionError(`Scanner '${id}' must define a non-empty name.`);
  }
  if (typeof descriptor.description !== 'string' || !descriptor.description.trim()) {
    throw new InvalidScannerDefinitionError(`Scanner '${id}' must define a non-empty description.`);
  }
  if (typeof descriptor.category !== 'string' || !descriptor.category.trim()) {
    throw new InvalidScannerDefinitionError(`Scanner '${id}' must define a non-empty category.`);
  }
  if (typeof descriptor.version !== 'string' || !descriptor.version.trim()) {
    throw new InvalidScannerDefinitionError(`Scanner '${id}' must define a non-empty version.`);
  }
  if (typeof descriptor.enabledByDefault !== 'boolean') {
    throw new InvalidScannerDefinitionError(
      `Scanner '${id}' must define boolean enabledByDefault.`
    );
  }
  if (typeof descriptor.passiveOnly !== 'boolean') {
    throw new InvalidScannerDefinitionError(`Scanner '${id}' must define boolean passiveOnly.`);
  }
  if (
    !Array.isArray(descriptor.supportedProfiles) ||
    descriptor.supportedProfiles.length === 0 ||
    !descriptor.supportedProfiles.every((p) => VALID_PROFILES.has(p as AssessmentProfile))
  ) {
    throw new InvalidScannerDefinitionError(
      `Scanner '${id}' must define at least one valid supportedProfile ('passive' | 'standard').`
    );
  }
  if (!VALID_RISK_LEVELS.has(descriptor.riskLevel as ScannerRiskLevel)) {
    throw new InvalidScannerDefinitionError(
      `Scanner '${id}' has invalid riskLevel '${String(descriptor.riskLevel)}'.`
    );
  }
  if (!VALID_EXECUTION_MODES.has(descriptor.executionMode as ScannerExecutionMode)) {
    throw new InvalidScannerDefinitionError(
      `Scanner '${id}' has invalid executionMode '${String(descriptor.executionMode)}'.`
    );
  }
  validateSchemaDefinition(id, descriptor.configurationSchema);

  if (requireExecute && typeof executeFn !== 'function') {
    throw new InvalidScannerDefinitionError(
      `Scanner '${id}' must implement an execute(context) function.`
    );
  }
}

function formatLegacyModeLabel(
  executionMode: ScannerExecutionMode,
  source: 'Built-in' | 'Custom',
  executable: boolean,
  implementationStatus: 'implemented' | 'planned' | 'unavailable'
): string {
  if (!executable) {
    return implementationStatus === 'planned' ? 'Planned (Not Yet Migrated)' : 'Unavailable';
  }
  if (source === 'Custom') return 'Custom Plugin';
  switch (executionMode) {
    case 'passive':
      return 'Passive';
    case 'active_safe':
      return 'Passive / Safe Canary';
    case 'static':
      return 'Passive / Static';
    case 'hybrid':
      return 'Hybrid Safe';
  }
}

/**
 * Deterministic, authoritative native TypeScript scanner registry.
 * Distinguishes real executable ScannerPlugin instances from planned/unavailable
 * roadmap descriptors so unregistered or unmigrated modules are never executed
 * or misrepresented as executable.
 */
export class ScannerRegistry {
  private readonly executableScanners = new Map<string, ScannerPlugin>();
  private readonly plannedDescriptors = new Map<string, PlannedScannerDescriptor>();
  private readonly aliasToCanonical = new Map<string, string>();
  private readonly orderedIds: string[] = [];

  register(scanner: ScannerPlugin): void {
    validateCommonDescriptor(scanner, true, scanner?.execute);
    if (this.executableScanners.has(scanner.id) || this.plannedDescriptors.has(scanner.id)) {
      throw new DuplicateScannerError(scanner.id);
    }
    this.executableScanners.set(scanner.id, scanner);
    this.orderedIds.push(scanner.id);
    if (Array.isArray(scanner.aliases)) {
      for (const alias of scanner.aliases) {
        if (typeof alias === 'string' && alias.trim()) {
          this.aliasToCanonical.set(alias.trim(), scanner.id);
        }
      }
    }
  }

  registerPlanned(descriptor: PlannedScannerDescriptor): void {
    validateCommonDescriptor(descriptor, false);
    if (
      descriptor.implementationStatus !== 'planned' &&
      descriptor.implementationStatus !== 'unavailable'
    ) {
      throw new InvalidScannerDefinitionError(
        `Planned descriptor '${descriptor.id}' must use implementationStatus 'planned' or 'unavailable'.`
      );
    }
    if (
      this.executableScanners.has(descriptor.id) ||
      this.plannedDescriptors.has(descriptor.id)
    ) {
      throw new DuplicateScannerError(descriptor.id);
    }
    this.plannedDescriptors.set(descriptor.id, descriptor);
    this.orderedIds.push(descriptor.id);
  }

  /**
   * Returns an executable ScannerPlugin only if it is registered as implemented.
   * Planned, unavailable, or unknown IDs always return undefined.
   */
  get(id: string): ScannerPlugin | undefined {
    const canonical = this.aliasToCanonical.get(id) ?? id;
    return this.executableScanners.get(canonical);
  }

  has(id: string): boolean {
    const canonical = this.aliasToCanonical.get(id) ?? id;
    return this.executableScanners.has(canonical) || this.plannedDescriptors.has(canonical);
  }

  listModules(): RegisteredModuleMetadata[] {
    const items: RegisteredModuleMetadata[] = [];
    for (const id of this.orderedIds) {
      const impl = this.executableScanners.get(id);
      if (impl) {
        const source = impl.source ?? 'Built-in';
        const completeness = impl.completeness ?? 'verified';
        const auditClassification =
          completeness === 'incomplete'
            ? 'implemented_but_incomplete'
            : 'implemented_and_verified';
        items.push({
          id: impl.id,
          name: impl.name,
          category: impl.category,
          description: impl.description,
          version: impl.version,
          enabledByDefault: impl.enabledByDefault,
          passiveOnly: impl.passiveOnly,
          supportedProfiles: [...impl.supportedProfiles],
          riskLevel: impl.riskLevel,
          executionMode: impl.executionMode,
          executable: true,
          implementationStatus: 'implemented',
          completeness,
          completenessNote: impl.completenessNote,
          auditClassification,
          aliases: impl.aliases ? [...impl.aliases] : undefined,
          configurationSchema: { ...impl.configurationSchema },
          source,
          mode: formatLegacyModeLabel(impl.executionMode, source, true, 'implemented'),
        });
        continue;
      }
      const planned = this.plannedDescriptors.get(id);
      if (planned) {
        const isUnavailable = planned.implementationStatus === 'unavailable';
        items.push({
          id: planned.id,
          name: planned.name,
          category: planned.category,
          description: planned.description,
          version: planned.version,
          enabledByDefault: planned.enabledByDefault,
          passiveOnly: planned.passiveOnly,
          supportedProfiles: [...planned.supportedProfiles],
          riskLevel: planned.riskLevel,
          executionMode: planned.executionMode,
          executable: false,
          implementationStatus: planned.implementationStatus,
          completeness: isUnavailable ? 'unavailable' : 'planned',
          completenessNote: planned.unavailableReason,
          auditClassification: isUnavailable ? 'registered_but_not_executable' : 'planned',
          unavailableReason: planned.unavailableReason,
          configurationSchema: { ...planned.configurationSchema },
          source: planned.source,
          mode: formatLegacyModeLabel(
            planned.executionMode,
            planned.source,
            false,
            planned.implementationStatus
          ),
        });
      }
    }
    return items;
  }

  /**
   * Maps registry metadata to the /api/plugins response contract while preserving
   * existing GUI fields (`name` as canonical module ID, `mode`, `source`).
   */
  listPluginApiDescriptors(): PluginApiDescriptor[] {
    return this.listModules().map((meta) => ({
      id: meta.id,
      name: meta.id,
      displayName: meta.name,
      category: meta.category,
      description: meta.description,
      version: meta.version,
      enabledByDefault: meta.enabledByDefault,
      passiveOnly: meta.passiveOnly,
      supportedProfiles: [...meta.supportedProfiles],
      riskLevel: meta.riskLevel,
      executionMode: meta.executionMode,
      executable: meta.executable,
      implementationStatus: meta.implementationStatus,
      completeness: meta.completeness,
      completenessNote: meta.completenessNote,
      auditClassification: meta.auditClassification,
      aliases: meta.aliases ? [...meta.aliases] : undefined,
      unavailableReason: meta.unavailableReason,
      configurationSchema: { ...meta.configurationSchema },
      mode: meta.mode,
      source: meta.source,
    }));
  }

  resolveEnabledModules(
    options: ResolveEnabledModulesOptions = {}
  ): ResolvedModuleSelection {
    const profile: AssessmentProfile = options.profile ?? 'passive';
    const requireAtLeastOne = options.requireAtLeastOne ?? true;

    const disabledInput = Array.isArray(options.disabledModuleIds)
      ? options.disabledModuleIds.map((x) => String(x).trim()).filter(Boolean)
      : [];
    const enabledInput = Array.isArray(options.enabledModuleIds)
      ? options.enabledModuleIds.map((x) => String(x).trim()).filter(Boolean)
      : null;

    // Build lookup from canonical ID, display name, and optional aliases to canonical ID
    const aliasToId = new Map<string, string>();
    for (const meta of this.listModules()) {
      aliasToId.set(meta.id, meta.id);
      aliasToId.set(meta.name, meta.id);
    }
    for (const impl of this.executableScanners.values()) {
      if (Array.isArray(impl.aliases)) {
        for (const alias of impl.aliases) {
          aliasToId.set(alias, impl.id);
        }
      }
    }

    const unknownSet = new Set<string>();
    const disabledSet = new Set<string>();
    for (const raw of disabledInput) {
      const resolvedId = aliasToId.get(raw);
      if (!resolvedId) {
        unknownSet.add(raw);
      } else {
        disabledSet.add(resolvedId);
      }
    }

    let explicitEnabledSet: Set<string> | null = null;
    if (enabledInput !== null) {
      explicitEnabledSet = new Set<string>();
      for (const raw of enabledInput) {
        const resolvedId = aliasToId.get(raw);
        if (!resolvedId) {
          unknownSet.add(raw);
        } else {
          explicitEnabledSet.add(resolvedId);
        }
      }
    }

    const executableModules: ScannerPlugin[] = [];
    const disabledIds: string[] = [];
    const skippedForProfileIds: string[] = [];
    const unavailableIds: string[] = [];

    for (const id of this.orderedIds) {
      const impl = this.executableScanners.get(id);
      if (impl) {
        const isDisabled =
          disabledSet.has(id) ||
          (explicitEnabledSet !== null
            ? !explicitEnabledSet.has(id)
            : !impl.enabledByDefault);

        if (isDisabled) {
          disabledIds.push(id);
          continue;
        }
        if (!impl.supportedProfiles.includes(profile)) {
          skippedForProfileIds.push(id);
          continue;
        }
        executableModules.push(impl);
        continue;
      }

      const planned = this.plannedDescriptors.get(id);
      if (planned) {
        const isDisabled =
          disabledSet.has(id) ||
          (explicitEnabledSet !== null && !explicitEnabledSet.has(id));
        if (isDisabled) {
          disabledIds.push(id);
        } else {
          unavailableIds.push(id);
        }
      }
    }

    if (requireAtLeastOne && executableModules.length === 0) {
      throw new EmptyScannerSelectionError(
        'Assessment rejected: zero executable scanner modules are enabled for this run.'
      );
    }

    return {
      executableModules,
      disabledIds,
      skippedForProfileIds,
      unavailableIds,
      unknownIds: Array.from(unknownSet),
    };
  }

  validateModuleSettings(
    moduleId: string,
    rawSettings: unknown
  ): ModuleSettingsValidationResult {
    const canonicalId = this.aliasToCanonical.get(moduleId) ?? moduleId;
    const schema =
      this.executableScanners.get(canonicalId)?.configurationSchema ??
      this.plannedDescriptors.get(canonicalId)?.configurationSchema;

    if (!schema) {
      return {
        valid: false,
        errors: [`Unknown scanner module '${moduleId}'.`],
        fieldErrors: {},
        normalized: {},
      };
    }

    const fieldErrors: Record<string, string[]> = {};
    const addFieldError = (fieldKey: string, msg: string) => {
      errors.push(msg);
      if (FORBIDDEN_KEYS.has(fieldKey)) {
        return;
      }
      if (!Object.prototype.hasOwnProperty.call(fieldErrors, fieldKey)) {
        fieldErrors[fieldKey] = [];
      }
      fieldErrors[fieldKey].push(msg);
    };

    const errors: string[] = [];

    if (rawSettings === undefined || rawSettings === null) {
      const normalized: Record<string, unknown> = {};
      for (const [key, def] of Object.entries(schema)) {
        if (def.default !== undefined) {
          normalized[key] = Array.isArray(def.default) ? [...def.default] : def.default;
        } else if (def.required) {
          addFieldError(key, `Missing required setting '${key}'.`);
        }
      }
      return { valid: errors.length === 0, errors, fieldErrors, normalized };
    }

    if (!isPlainObject(rawSettings)) {
      return {
        valid: false,
        errors: [`Settings for module '${moduleId}' must be a key-value object.`],
        fieldErrors: {},
        normalized: {},
      };
    }

    const normalized: Record<string, unknown> = {};

    for (const key of Object.keys(rawSettings)) {
      if (FORBIDDEN_KEYS.has(key)) {
        addFieldError(key, `Forbidden configuration key '${key}'.`);
        continue;
      }
      if (!Object.prototype.hasOwnProperty.call(schema, key)) {
        addFieldError(key, `Unknown setting '${key}' for module '${moduleId}'.`);
      }
    }

    for (const [key, def] of Object.entries(schema)) {
      const hasValue = Object.prototype.hasOwnProperty.call(rawSettings, key);
      const value = hasValue ? rawSettings[key] : def.default;

      if (value === undefined) {
        if (def.required) {
          addFieldError(key, `Missing required setting '${key}'.`);
        }
        continue;
      }

      if (def.type === 'boolean') {
        if (typeof value !== 'boolean') {
          addFieldError(key, `Setting '${key}' must be a boolean.`);
        } else {
          normalized[key] = value;
        }
      } else if (def.type === 'number') {
        if (typeof value !== 'number' || !Number.isFinite(value)) {
          addFieldError(key, `Setting '${key}' must be a finite number.`);
        } else {
          if (def.min !== undefined && value < def.min) {
            addFieldError(key, `Setting '${key}' must be >= ${def.min}.`);
          }
          if (def.max !== undefined && value > def.max) {
            addFieldError(key, `Setting '${key}' must be <= ${def.max}.`);
          }
          normalized[key] = value;
        }
      } else if (def.type === 'string') {
        if (typeof value !== 'string') {
          addFieldError(key, `Setting '${key}' must be a string.`);
        } else {
          const trimmed = value.trim();
          const maxLen = def.maxLength ?? 256;
          if (def.required && !trimmed) {
            addFieldError(key, `Setting '${key}' cannot be empty.`);
          } else if (trimmed.length > maxLen) {
            addFieldError(key, `Setting '${key}' must be at most ${maxLen} characters.`);
          } else if (trimmed && def.pattern && !new RegExp(def.pattern).test(trimmed)) {
            addFieldError(key, `Setting '${key}' does not match the required format.`);
          } else {
            normalized[key] = trimmed;
          }
        }
      } else if (def.type === 'enum') {
        if (typeof value !== 'string' || !def.enum?.includes(value)) {
          addFieldError(
            key,
            `Setting '${key}' must be one of [${(def.enum || []).join(', ')}].`
          );
        } else {
          normalized[key] = value;
        }
      } else if (def.type === 'string_list') {
        if (!Array.isArray(value)) {
          addFieldError(key, `Setting '${key}' must be an array of strings.`);
        } else {
          const maxItems = def.maxItems ?? 20;
          const maxLen = def.maxLength ?? 128;
          const pattern = def.pattern ? new RegExp(def.pattern) : null;
          if (value.length > maxItems) {
            addFieldError(key, `Setting '${key}' may contain at most ${maxItems} item(s).`);
          }
          const cleaned: string[] = [];
          const seen = new Set<string>();
          for (let i = 0; i < value.length; i++) {
            const item = value[i];
            if (typeof item !== 'string') {
              addFieldError(key, `Setting '${key}' item #${i + 1} must be a string.`);
              continue;
            }
            const trimmed = item.trim();
            if (!trimmed) {
              addFieldError(key, `Setting '${key}' cannot contain empty items.`);
              continue;
            }
            if (trimmed.length > maxLen) {
              addFieldError(
                key,
                `Setting '${key}' item '${trimmed.slice(0, 24)}...' exceeds ${maxLen} characters.`
              );
              continue;
            }
            if (pattern && !pattern.test(trimmed)) {
              addFieldError(
                key,
                `Setting '${key}' item '${trimmed}' contains unsupported characters.`
              );
              continue;
            }
            if (!seen.has(trimmed)) {
              seen.add(trimmed);
              cleaned.push(trimmed);
            }
          }
          if (def.required && cleaned.length === 0) {
            addFieldError(key, `Setting '${key}' requires at least one item.`);
          }
          normalized[key] = cleaned;
        }
      }
    }

    return {
      valid: errors.length === 0,
      errors,
      fieldErrors,
      normalized: errors.length === 0 ? normalized : {},
    };
  }
}
