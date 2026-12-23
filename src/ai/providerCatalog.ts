export type ManagedAiProviderType =
  | 'openai'
  | 'anthropic'
  | 'xai'
  | 'gemini'
  | 'ollama';

export const MANAGED_AI_PROVIDER_TYPES: readonly ManagedAiProviderType[] = [
  'openai',
  'anthropic',
  'xai',
  'gemini',
  'ollama',
] as const;

export interface AiProviderModelOption {
  readonly id: string;
  readonly label: string;
}

export interface AiProviderDefinition {
  readonly type: ManagedAiProviderType;
  readonly displayName: string;
  readonly vendor: string;
  readonly description: string;
  readonly requiresApiKey: boolean;
  readonly isLocalProvider: boolean;
  readonly defaultBaseUrl: string;
  readonly allowedDefaultHosts: readonly string[];
  readonly supportsCustomBaseUrl: boolean;
  readonly supportsModelDiscovery: boolean;
  readonly supportsCustomModelId: boolean;
  readonly supportsMaxOutputTokens: boolean;
  readonly supportsTemperature: boolean;
  readonly supportsTopP: boolean;
  readonly defaultModel: string;
  readonly suggestedModels: readonly AiProviderModelOption[];
  readonly defaultTimeoutMs: number;
  readonly defaultMaxOutputTokens: number;
  readonly authHeaderDescription: string;
  readonly connectivityProbeDescription: string;
  readonly completionEndpointDescription: string;
  readonly runtimeExecutionSupported: boolean;
}

export const AI_PROVIDER_DEFINITIONS: Readonly<
  Record<ManagedAiProviderType, AiProviderDefinition>
> = {
  openai: {
    type: 'openai',
    displayName: 'OpenAI',
    vendor: 'OpenAI',
    description:
      'OpenAI REST API over HTTPS with Bearer token authentication, live model discovery, and JSON chat completions.',
    requiresApiKey: true,
    isLocalProvider: false,
    defaultBaseUrl: 'https://api.openai.com',
    allowedDefaultHosts: ['api.openai.com'],
    supportsCustomBaseUrl: true,
    supportsModelDiscovery: true,
    supportsCustomModelId: true,
    supportsMaxOutputTokens: true,
    supportsTemperature: true,
    supportsTopP: true,
    defaultModel: 'gpt-4o-mini',
    suggestedModels: [
      { id: 'gpt-4o-mini', label: 'GPT-4o mini' },
      { id: 'gpt-4o', label: 'GPT-4o' },
      { id: 'gpt-4.1-mini', label: 'GPT-4.1 mini' },
      { id: 'gpt-4.1', label: 'GPT-4.1' },
      { id: 'o4-mini', label: 'o4-mini' },
    ],
    defaultTimeoutMs: 15_000,
    defaultMaxOutputTokens: 4_096,
    authHeaderDescription: 'Authorization: Bearer <API_KEY>',
    connectivityProbeDescription: 'Authenticated GET /v1/models',
    completionEndpointDescription: 'Authenticated POST /v1/chat/completions',
    runtimeExecutionSupported: true,
  },
  anthropic: {
    type: 'anthropic',
    displayName: 'Anthropic Claude',
    vendor: 'Anthropic',
    description:
      'Anthropic Messages & Models REST API over HTTPS with x-api-key and anthropic-version headers.',
    requiresApiKey: true,
    isLocalProvider: false,
    defaultBaseUrl: 'https://api.anthropic.com',
    allowedDefaultHosts: ['api.anthropic.com'],
    supportsCustomBaseUrl: true,
    supportsModelDiscovery: true,
    supportsCustomModelId: true,
    supportsMaxOutputTokens: true,
    supportsTemperature: true,
    supportsTopP: true,
    defaultModel: 'claude-3-5-sonnet-latest',
    suggestedModels: [
      { id: 'claude-3-5-sonnet-latest', label: 'Claude 3.5 Sonnet (latest)' },
      { id: 'claude-3-5-haiku-latest', label: 'Claude 3.5 Haiku (latest)' },
      { id: 'claude-3-7-sonnet-latest', label: 'Claude 3.7 Sonnet (latest)' },
      { id: 'claude-sonnet-4-0', label: 'Claude Sonnet 4' },
    ],
    defaultTimeoutMs: 15_000,
    defaultMaxOutputTokens: 4_096,
    authHeaderDescription: 'x-api-key: <API_KEY> + anthropic-version: 2023-06-01',
    connectivityProbeDescription: 'Authenticated GET /v1/models',
    completionEndpointDescription: 'Authenticated POST /v1/messages',
    runtimeExecutionSupported: true,
  },
  xai: {
    type: 'xai',
    displayName: 'xAI Grok',
    vendor: 'xAI',
    description:
      'xAI OpenAI-compatible REST API over HTTPS with Bearer token authentication and chat completions.',
    requiresApiKey: true,
    isLocalProvider: false,
    defaultBaseUrl: 'https://api.x.ai',
    allowedDefaultHosts: ['api.x.ai'],
    supportsCustomBaseUrl: true,
    supportsModelDiscovery: true,
    supportsCustomModelId: true,
    supportsMaxOutputTokens: true,
    supportsTemperature: true,
    supportsTopP: true,
    defaultModel: 'grok-3-mini',
    suggestedModels: [
      { id: 'grok-3-mini', label: 'Grok 3 mini' },
      { id: 'grok-3', label: 'Grok 3' },
      { id: 'grok-2-latest', label: 'Grok 2 (latest)' },
    ],
    defaultTimeoutMs: 15_000,
    defaultMaxOutputTokens: 4_096,
    authHeaderDescription: 'Authorization: Bearer <API_KEY>',
    connectivityProbeDescription: 'Authenticated GET /v1/models',
    completionEndpointDescription: 'Authenticated POST /v1/chat/completions',
    runtimeExecutionSupported: true,
  },
  gemini: {
    type: 'gemini',
    displayName: 'Google Gemini',
    vendor: 'Google',
    description:
      'Google Generative Language REST API over HTTPS using header-based x-goog-api-key authentication (never query string).',
    requiresApiKey: true,
    isLocalProvider: false,
    defaultBaseUrl: 'https://generativelanguage.googleapis.com',
    allowedDefaultHosts: ['generativelanguage.googleapis.com'],
    supportsCustomBaseUrl: true,
    supportsModelDiscovery: true,
    supportsCustomModelId: true,
    supportsMaxOutputTokens: true,
    supportsTemperature: true,
    supportsTopP: true,
    defaultModel: 'gemini-2.5-flash',
    suggestedModels: [
      { id: 'gemini-2.5-flash', label: 'Gemini 2.5 Flash' },
      { id: 'gemini-2.5-pro', label: 'Gemini 2.5 Pro' },
      { id: 'gemini-4-hydrogen', label: 'Gemini 4 Hydrogen' },
      { id: 'gemini-4-neon', label: 'Gemini 4 Neon' },
      { id: 'gemini-3.5-flash-lite', label: 'Gemini 3.5 Flash Lite' },
    ],
    defaultTimeoutMs: 15_000,
    defaultMaxOutputTokens: 4_096,
    authHeaderDescription: 'x-goog-api-key: <API_KEY>',
    connectivityProbeDescription: 'Authenticated GET /v1beta/models',
    completionEndpointDescription: 'Authenticated POST /v1beta/models/{model}:generateContent',
    runtimeExecutionSupported: true,
  },
  ollama: {
    type: 'ollama',
    displayName: 'Ollama (Local)',
    vendor: 'Ollama',
    description:
      'Self-hosted Ollama local inference runtime restricted to loopback by default (optional RFC1918 LAN via SOVAEYE_ALLOW_LAN_OLLAMA=true).',
    requiresApiKey: false,
    isLocalProvider: true,
    defaultBaseUrl: 'http://127.0.0.1:11434',
    allowedDefaultHosts: ['127.0.0.1', 'localhost', '::1'],
    supportsCustomBaseUrl: true,
    supportsModelDiscovery: true,
    supportsCustomModelId: true,
    supportsMaxOutputTokens: true,
    supportsTemperature: true,
    supportsTopP: true,
    defaultModel: 'llama3.1',
    suggestedModels: [
      { id: 'llama3.1', label: 'Llama 3.1' },
      { id: 'llama3.2', label: 'Llama 3.2' },
      { id: 'qwen2.5', label: 'Qwen 2.5' },
      { id: 'mistral', label: 'Mistral' },
    ],
    defaultTimeoutMs: 15_000,
    defaultMaxOutputTokens: 4_096,
    authHeaderDescription: 'Optional Authorization: Bearer <TOKEN> (when fronted by local proxy)',
    connectivityProbeDescription: 'Read-only GET /api/tags',
    completionEndpointDescription: 'POST /api/chat (stream: false)',
    runtimeExecutionSupported: true,
  },
};

export function isManagedAiProviderType(
  value: unknown
): value is ManagedAiProviderType {
  return (
    typeof value === 'string' &&
    (MANAGED_AI_PROVIDER_TYPES as readonly string[]).includes(value)
  );
}

export function getAiProviderDefinition(
  providerType: ManagedAiProviderType
): AiProviderDefinition {
  return AI_PROVIDER_DEFINITIONS[providerType];
}
