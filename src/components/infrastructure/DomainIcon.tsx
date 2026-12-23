import {
  Boxes,
  Cloud,
  HardDrive,
  Monitor,
  Network,
  Server,
  Terminal,
  Users,
} from 'lucide-react';
import type { DomainIconKey } from './domainCatalogUtils';

interface DomainIconProps {
  iconKey: DomainIconKey;
  className?: string;
}

export function DomainIcon({ iconKey, className = 'h-5 w-5' }: DomainIconProps) {
  switch (iconKey) {
    case 'windows':
      return <Monitor className={className} aria-hidden="true" />;
    case 'linux':
      return <Terminal className={className} aria-hidden="true" />;
    case 'ad_identity':
      return <Users className={className} aria-hidden="true" />;
    case 'vmware':
      return <Server className={className} aria-hidden="true" />;
    case 'network':
      return <Network className={className} aria-hidden="true" />;
    case 'containers':
      return <Boxes className={className} aria-hidden="true" />;
    case 'cloud':
      return <Cloud className={className} aria-hidden="true" />;
    case 'storage':
      return <HardDrive className={className} aria-hidden="true" />;
  }
}
