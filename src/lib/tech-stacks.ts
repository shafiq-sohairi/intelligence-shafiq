export type StackCategory =
  | 'Cloud & Infrastructure'
  | 'Web & Network Security'
  | 'Languages & Ecosystems'
  | 'Frameworks & Apps'
  | 'Databases & Endpoints';

export interface TechStackDefinition {
  id: string;
  label: string;
  category: StackCategory;
  shortDesc: string;
  /** CPE 2.3 vendor names (exact lowercase) */
  cpeVendors?: string[];
  /** CPE 2.3 vendor:product or *:product matches */
  cpeProducts?: string[];
  /** GitHub Advisory Database ecosystem names (lowercase) */
  ghsaEcosystems?: string[];
  /** Package names or prefixes in GHSA */
  ghsaPackages?: string[];
  /** Strict word-boundary regexes for day-0 CVE / Briefing tagging before NIST CPE enrichment */
  keywords: RegExp[];
}

export interface StackPreset {
  id: string;
  label: string;
  description: string;
  stackIds: string[];
}

export const TECH_STACK_CATALOG: TechStackDefinition[] = [
  // Cloud & Infrastructure
  {
    id: 'docker',
    label: 'Docker / Moby',
    category: 'Cloud & Infrastructure',
    shortDesc: 'Docker Engine, CLI, BuildKit, containerd',
    cpeVendors: ['docker', 'mobyproject'],
    cpeProducts: ['docker', 'moby', 'containerd', 'runc'],
    keywords: [/\bdocker\b/i, /\bcontainerd\b/i, /\bbuildkit\b/i, /\brunc\b/i],
  },
  {
    id: 'kubernetes',
    label: 'Kubernetes',
    category: 'Cloud & Infrastructure',
    shortDesc: 'k8s control plane, kubelet, ingress-nginx, Helm',
    cpeVendors: ['kubernetes', 'helm'],
    cpeProducts: ['kubernetes', 'ingress-nginx', 'helm'],
    keywords: [/\bkubernetes\b/i, /\bkubelet\b/i, /\bingress-nginx\b/i, /\bkubectl\b/i],
  },
  {
    id: 'linux-kernel',
    label: 'Linux Kernel',
    category: 'Cloud & Infrastructure',
    shortDesc: 'Upstream Linux kernel subsystems & drivers',
    cpeVendors: ['linux'],
    cpeProducts: ['linux_kernel'],
    keywords: [/\blinux kernel\b/i],
  },
  {
    id: 'ubuntu',
    label: 'Ubuntu',
    category: 'Cloud & Infrastructure',
    shortDesc: 'Canonical Ubuntu Linux & core packages',
    cpeVendors: ['canonical'],
    cpeProducts: ['ubuntu_linux'],
    keywords: [/\bubuntu\b/i, /\bcanonical\b/i],
  },
  {
    id: 'debian',
    label: 'Debian',
    category: 'Cloud & Infrastructure',
    shortDesc: 'Debian GNU/Linux distribution',
    cpeVendors: ['debian'],
    cpeProducts: ['debian_linux'],
    keywords: [/\bdebian\b/i],
  },
  {
    id: 'rhel',
    label: 'Red Hat / RHEL',
    category: 'Cloud & Infrastructure',
    shortDesc: 'RHEL, OpenShift, Fedora & Red Hat packages',
    cpeVendors: ['redhat', 'fedoraproject'],
    cpeProducts: ['enterprise_linux', 'openshift'],
    keywords: [/\bred hat\b/i, /\brhel\b/i, /\bopenshift\b/i],
  },
  {
    id: 'aws',
    label: 'AWS',
    category: 'Cloud & Infrastructure',
    shortDesc: 'Amazon Web Services SDKs, agents & Linux',
    cpeVendors: ['amazon'],
    cpeProducts: ['aws', 'amazon_linux'],
    keywords: [/\bamazon web services\b/i, /\baws\b/i, /\bamazon linux\b/i],
  },
  {
    id: 'cloudflare',
    label: 'Cloudflare',
    category: 'Cloud & Infrastructure',
    shortDesc: 'cloudflared, Pingora, Workers, Wrangler',
    cpeVendors: ['cloudflare'],
    cpeProducts: ['cloudflared', 'wrangler', 'workerd', 'pingora'],
    keywords: [/\bcloudflare\b/i, /\bcloudflared\b/i, /\bworkerd\b/i],
  },
  {
    id: 'terraform',
    label: 'Terraform / Vault',
    category: 'Cloud & Infrastructure',
    shortDesc: 'HashiCorp Terraform, Vault, Consul, Nomad',
    cpeVendors: ['hashicorp'],
    cpeProducts: ['terraform', 'vault', 'consul', 'nomad'],
    keywords: [/\bterraform\b/i, /\bhashicorp\b/i],
  },
  {
    id: 'vmware',
    label: 'VMware ESXi / vCenter',
    category: 'Cloud & Infrastructure',
    shortDesc: 'Broadcom VMware ESXi, vCenter, Workstation',
    cpeVendors: ['vmware'],
    cpeProducts: ['esxi', 'vcenter_server', 'workstation', 'fusion'],
    keywords: [/\bvmware\b/i, /\besxi\b/i, /\bvcenter\b/i],
  },
  {
    id: 'proxmox',
    label: 'Proxmox VE',
    category: 'Cloud & Infrastructure',
    shortDesc: 'Proxmox Virtual Environment & Backup Server',
    cpeVendors: ['proxmox'],
    cpeProducts: ['virtual_environment', 'proxmox_backup_server'],
    keywords: [/\bproxmox\b/i],
  },

  // Web & Network Security
  {
    id: 'nginx',
    label: 'NGINX',
    category: 'Web & Network Security',
    shortDesc: 'F5 NGINX HTTP proxy, Plus & NJS',
    cpeVendors: ['nginx', 'f5'],
    cpeProducts: ['nginx'],
    keywords: [/\bnginx\b/i],
  },
  {
    id: 'apache',
    label: 'Apache HTTP / Tomcat',
    category: 'Web & Network Security',
    shortDesc: 'Apache httpd, Tomcat, Struts & Kafka',
    cpeVendors: ['apache'],
    cpeProducts: ['http_server', 'tomcat', 'struts', 'kafka', 'activemq'],
    keywords: [/\bapache http\b/i, /\bapache tomcat\b/i, /\bapache struts\b/i, /\bactivemq\b/i],
  },
  {
    id: 'caddy-traefik',
    label: 'Caddy & Traefik',
    category: 'Web & Network Security',
    shortDesc: 'Modern reverse proxies Caddy & Traefik',
    cpeVendors: ['caddyserver', 'traefik'],
    cpeProducts: ['caddy', 'traefik'],
    keywords: [/\bcaddy\b/i, /\btraefik\b/i],
  },
  {
    id: 'fortinet',
    label: 'Fortinet / FortiOS',
    category: 'Web & Network Security',
    shortDesc: 'FortiGate FortiOS, FortiManager, FortiAnalyzer',
    cpeVendors: ['fortinet'],
    cpeProducts: ['fortios', 'fortimanager', 'fortiproxy', 'forticlient'],
    keywords: [/\bfortinet\b/i, /\bfortios\b/i, /\bfortigate\b/i, /\bfortimanager\b/i],
  },
  {
    id: 'paloalto',
    label: 'Palo Alto PAN-OS',
    category: 'Web & Network Security',
    shortDesc: 'PAN-OS, GlobalProtect, Expedition, Cortex',
    cpeVendors: ['paloaltonetworks'],
    cpeProducts: ['pan-os', 'globalprotect', 'expedition'],
    keywords: [/\bpalo alto\b/i, /\bpan-os\b/i, /\bglobalprotect\b/i],
  },
  {
    id: 'cisco',
    label: 'Cisco IOS / ASA',
    category: 'Web & Network Security',
    shortDesc: 'Cisco IOS XE, ASA, FTD, ISE, Duo',
    cpeVendors: ['cisco'],
    cpeProducts: ['ios', 'ios_xe', 'adaptive_security_appliance_software', 'firepower_threat_defense'],
    keywords: [/\bcisco\b/i, /\bios xe\b/i],
  },
  {
    id: 'ivanti',
    label: 'Ivanti / Pulse',
    category: 'Web & Network Security',
    shortDesc: 'Ivanti Connect Secure, Policy Secure, EPM, CSA',
    cpeVendors: ['ivanti'],
    cpeProducts: ['connect_secure', 'policy_secure', 'endpoint_manager'],
    keywords: [/\bivanti\b/i],
  },
  {
    id: 'openssh-openssl',
    label: 'OpenSSH & OpenSSL',
    category: 'Web & Network Security',
    shortDesc: 'Core SSH daemon and TLS/crypto libraries',
    cpeVendors: ['openbsd', 'openssl'],
    cpeProducts: ['openssh', 'openssl'],
    keywords: [/\bopenssh\b/i, /\bopenssl\b/i],
  },

  // Languages & Ecosystems
  {
    id: 'nodejs',
    label: 'Node.js / npm',
    category: 'Languages & Ecosystems',
    shortDesc: 'Node.js runtime and npm JavaScript packages',
    cpeVendors: ['nodejs'],
    cpeProducts: ['node.js'],
    ghsaEcosystems: ['npm'],
    keywords: [/\bnode\.js\b/i, /\bnpm package\b/i],
  },
  {
    id: 'python',
    label: 'Python / PyPI',
    category: 'Languages & Ecosystems',
    shortDesc: 'CPython runtime, PyPI packages, FastAPI, Django',
    cpeVendors: ['python', 'djangoproject', 'palletsprojects'],
    cpeProducts: ['python', 'django', 'flask'],
    ghsaEcosystems: ['pip'],
    keywords: [/\bpython\b/i, /\bpypi\b/i, /\bdjango\b/i, /\bfastapi\b/i, /\bpytorch\b/i],
  },
  {
    id: 'golang',
    label: 'Go (Golang)',
    category: 'Languages & Ecosystems',
    shortDesc: 'Go stdlib, toolchain & Go modules',
    cpeVendors: ['golang'],
    cpeProducts: ['go'],
    ghsaEcosystems: ['go'],
    keywords: [/\bgolang\b/i, /\bgo standard library\b/i],
  },
  {
    id: 'rust',
    label: 'Rust / Cargo',
    category: 'Languages & Ecosystems',
    shortDesc: 'Rust compiler, stdlib & crates.io ecosystem',
    cpeVendors: ['rust-lang'],
    cpeProducts: ['rust'],
    ghsaEcosystems: ['rust'],
    keywords: [/\brust crate\b/i, /\bcargo\b/i],
  },
  {
    id: 'java',
    label: 'Java / Maven / Spring',
    category: 'Languages & Ecosystems',
    shortDesc: 'OpenJDK, Maven packages, Spring Boot / Framework',
    cpeVendors: ['oracle', 'vmware', 'pivotal_software'],
    cpeProducts: ['jdk', 'jre', 'spring_framework', 'spring_boot'],
    ghsaEcosystems: ['maven'],
    keywords: [/\bspring framework\b/i, /\bspring boot\b/i, /\bopenjdk\b/i, /\bmaven\b/i],
  },
  {
    id: 'php',
    label: 'PHP / Composer',
    category: 'Languages & Ecosystems',
    shortDesc: 'PHP runtime, Composer packages, Laravel, Symfony',
    cpeVendors: ['php', 'laravel', 'sensiolabs'],
    cpeProducts: ['php', 'laravel', 'symfony'],
    ghsaEcosystems: ['composer'],
    keywords: [/\bphp\b/i, /\blaravel\b/i, /\bsymfony\b/i],
  },
  {
    id: 'dotnet',
    label: '.NET / NuGet',
    category: 'Languages & Ecosystems',
    shortDesc: 'ASP.NET Core, .NET runtime & NuGet packages',
    cpeProducts: ['.net', 'asp.net_core'],
    ghsaEcosystems: ['nuget'],
    keywords: [/\basp\.net\b/i, /\b\.net core\b/i, /\bnuget\b/i],
  },
  {
    id: 'ruby',
    label: 'Ruby / Rails',
    category: 'Languages & Ecosystems',
    shortDesc: 'Ruby runtime, RubyGems & Ruby on Rails',
    cpeVendors: ['ruby-lang', 'rubyonrails'],
    cpeProducts: ['ruby', 'rails'],
    ghsaEcosystems: ['rubygems'],
    keywords: [/\bruby on rails\b/i, /\brubygems\b/i],
  },

  // Frameworks & Apps
  {
    id: 'nextjs',
    label: 'Next.js',
    category: 'Frameworks & Apps',
    shortDesc: 'Vercel Next.js framework & App Router',
    cpeVendors: ['vercel'],
    cpeProducts: ['next.js'],
    ghsaPackages: ['next', '@next/'],
    keywords: [/\bnext\.js\b/i, /\bnextjs\b/i],
  },
  {
    id: 'react',
    label: 'React',
    category: 'Frameworks & Apps',
    shortDesc: 'React, React DOM, React Router & Vite ecosystem',
    cpeVendors: ['facebook', 'meta'],
    cpeProducts: ['react'],
    ghsaPackages: ['react', 'react-dom', 'react-router', 'vite'],
    keywords: [/\breact router\b/i, /\bvite\b/i],
  },
  {
    id: 'wordpress',
    label: 'WordPress',
    category: 'Frameworks & Apps',
    shortDesc: 'WordPress core, themes & plugins',
    cpeVendors: ['wordpress'],
    cpeProducts: ['wordpress'],
    keywords: [/\bwordpress\b/i],
  },
  {
    id: 'gitlab',
    label: 'GitLab',
    category: 'Frameworks & Apps',
    shortDesc: 'GitLab CE/EE & GitLab Runner',
    cpeVendors: ['gitlab'],
    cpeProducts: ['gitlab', 'gitlab_runner'],
    keywords: [/\bgitlab\b/i],
  },
  {
    id: 'github',
    label: 'GitHub / Actions',
    category: 'Frameworks & Apps',
    shortDesc: 'GitHub Enterprise Server, Actions & CLI',
    cpeVendors: ['github'],
    cpeProducts: ['enterprise_server'],
    ghsaEcosystems: ['actions'],
    keywords: [/\bgithub enterprise\b/i, /\bgithub actions\b/i],
  },
  {
    id: 'jenkins',
    label: 'Jenkins',
    category: 'Frameworks & Apps',
    shortDesc: 'Jenkins CI controller & plugins',
    cpeVendors: ['jenkins'],
    cpeProducts: ['jenkins'],
    keywords: [/\bjenkins\b/i],
  },
  {
    id: 'grafana',
    label: 'Grafana / Prometheus',
    category: 'Frameworks & Apps',
    shortDesc: 'Grafana observability, Loki, Prometheus',
    cpeVendors: ['grafana', 'prometheus'],
    cpeProducts: ['grafana', 'loki', 'prometheus'],
    keywords: [/\bgrafana\b/i, /\bprometheus\b/i],
  },
  {
    id: 'keycloak',
    label: 'Keycloak / OIDC',
    category: 'Frameworks & Apps',
    shortDesc: 'Keycloak IAM, OAuth2 & SAML SSO',
    cpeProducts: ['keycloak'],
    keywords: [/\bkeycloak\b/i],
  },

  // Databases & Endpoints
  {
    id: 'postgresql',
    label: 'PostgreSQL',
    category: 'Databases & Endpoints',
    shortDesc: 'PostgreSQL server, pgAdmin & extensions',
    cpeVendors: ['postgresql'],
    cpeProducts: ['postgresql'],
    ghsaPackages: ['pg'],
    keywords: [/\bpostgresql\b/i, /\bpostgres\b/i],
  },
  {
    id: 'mysql',
    label: 'MySQL / MariaDB',
    category: 'Databases & Endpoints',
    shortDesc: 'Oracle MySQL & MariaDB Server',
    cpeVendors: ['mariadb'],
    cpeProducts: ['mysql', 'mariadb'],
    keywords: [/\bmysql\b/i, /\bmariadb\b/i],
  },
  {
    id: 'redis',
    label: 'Redis / Valkey',
    category: 'Databases & Endpoints',
    shortDesc: 'Redis & Valkey in-memory data stores',
    cpeVendors: ['redis', 'redislabs', 'valkey'],
    cpeProducts: ['redis', 'valkey'],
    keywords: [/\bredis\b/i, /\bvalkey\b/i],
  },
  {
    id: 'mongodb',
    label: 'MongoDB',
    category: 'Databases & Endpoints',
    shortDesc: 'MongoDB Server, Atlas & drivers',
    cpeVendors: ['mongodb'],
    cpeProducts: ['mongodb'],
    keywords: [/\bmongodb\b/i],
  },
  {
    id: 'macos',
    label: 'macOS / Apple',
    category: 'Databases & Endpoints',
    shortDesc: 'Apple macOS, iOS, Safari, WebKit & XNU',
    cpeVendors: ['apple'],
    cpeProducts: ['macos', 'mac_os_x', 'iphone_os', 'safari', 'webkit'],
    keywords: [/\bmacos\b/i, /\bwebkit\b/i, /\bapple safari\b/i],
  },
  {
    id: 'windows',
    label: 'Windows / Microsoft',
    category: 'Databases & Endpoints',
    shortDesc: 'Windows Server/11, Exchange, SharePoint, M365',
    cpeVendors: ['microsoft'],
    cpeProducts: ['windows_10', 'windows_11', 'windows_server_2022', 'exchange_server', 'sharepoint_server'],
    keywords: [/\bmicrosoft windows\b/i, /\bwindows server\b/i, /\bmicrosoft exchange\b/i, /\bsharepoint\b/i],
  },
  {
    id: 'chromium',
    label: 'Chrome / Chromium',
    category: 'Databases & Endpoints',
    shortDesc: 'Google Chrome, Chromium, V8 & Electron',
    cpeVendors: ['google'],
    cpeProducts: ['chrome'],
    ghsaPackages: ['electron'],
    keywords: [/\bgoogle chrome\b/i, /\bchromium\b/i, /\bv8 engine\b/i, /\belectron\b/i],
  },
];

export const TECH_STACK_BY_ID = new Map<string, TechStackDefinition>(
  TECH_STACK_CATALOG.map((item) => [item.id, item])
);

export const STACK_CATEGORIES: StackCategory[] = [
  'Cloud & Infrastructure',
  'Web & Network Security',
  'Languages & Ecosystems',
  'Frameworks & Apps',
  'Databases & Endpoints',
];

export const STACK_PRESETS: StackPreset[] = [
  {
    id: 'modern-web',
    label: 'Modern Web & Full-Stack JS',
    description: 'Next.js, React, Node.js/npm, PostgreSQL, Redis, Docker, Cloudflare',
    stackIds: ['nextjs', 'react', 'nodejs', 'postgresql', 'redis', 'docker', 'cloudflare'],
  },
  {
    id: 'cloud-k8s',
    label: 'Cloud, Containers & Linux',
    description: 'Kubernetes, Docker, Linux Kernel, Ubuntu, NGINX, Terraform, Grafana',
    stackIds: ['kubernetes', 'docker', 'linux-kernel', 'ubuntu', 'nginx', 'terraform', 'grafana'],
  },
  {
    id: 'python-ai',
    label: 'Python, Backend & Data',
    description: 'Python/PyPI, Go, PostgreSQL, Redis, Docker, Linux Kernel, OpenSSH/OpenSSL',
    stackIds: ['python', 'golang', 'postgresql', 'redis', 'docker', 'linux-kernel', 'openssh-openssl'],
  },
  {
    id: 'perimeter-soc',
    label: 'Enterprise SOC & Perimeter',
    description: 'Fortinet, Palo Alto PAN-OS, Cisco, Ivanti, VMware ESXi, Windows, OpenSSH/OpenSSL',
    stackIds: ['fortinet', 'paloalto', 'cisco', 'ivanti', 'vmware', 'windows', 'openssh-openssl'],
  },
  {
    id: 'mac-selfhosted',
    label: 'macOS & Self-Hosted Homelab',
    description: 'macOS/Apple, Cloudflare, Docker, Caddy/Traefik, Proxmox, Debian, OpenSSH/OpenSSL',
    stackIds: ['macos', 'cloudflare', 'docker', 'caddy-traefik', 'proxmox', 'debian', 'openssh-openssl'],
  },
];

export const STACK_COOKIE_NAME = 'ti_stack';

export function sanitizeCustomKeyword(raw: string): string {
  return raw
    .replace(/^kw:/i, '')
    .replace(/[^a-z0-9._\-+/ ]+/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase()
    .slice(0, 32);
}

export function isCustomKeywordStackId(id: string): boolean {
  return id.startsWith('kw:') && id.length > 4;
}

export function getStackItemLabel(id: string): string {
  if (isCustomKeywordStackId(id)) {
    return `"${id.slice(3)}"`;
  }
  return TECH_STACK_BY_ID.get(id)?.label ?? id;
}

export function splitStackTokens(stackIds?: string[]): {
  builtinIds: string[];
  keywords: string[];
} {
  const builtinIds: string[] = [];
  const keywords: string[] = [];

  for (const raw of stackIds ?? []) {
    if (!raw) continue;
    if (isCustomKeywordStackId(raw)) {
      const kw = sanitizeCustomKeyword(raw);
      if (kw.length >= 2) keywords.push(kw);
    } else if (TECH_STACK_BY_ID.has(raw)) {
      builtinIds.push(raw);
    }
  }

  return {
    builtinIds: Array.from(new Set(builtinIds)),
    keywords: Array.from(new Set(keywords)),
  };
}

export function parseStackSelection(raw: string | string[] | undefined | null): string[] {
  if (!raw) return [];
  let joined = Array.isArray(raw) ? raw.join(',') : raw;
  try {
    joined = decodeURIComponent(joined);
  } catch {
    // keep raw if malformed percent sequence
  }
  const lowerTrimmed = joined.trim().toLowerCase();
  if (lowerTrimmed === 'none' || lowerTrimmed === 'all' || lowerTrimmed === 'global') {
    return [];
  }

  const out: string[] = [];
  for (const part of joined.split(',')) {
    let token = part.trim();
    try {
      token = decodeURIComponent(token).trim();
    } catch {
      // ignore
    }
    const lower = token.toLowerCase();
    if (!lower) continue;
    if (TECH_STACK_BY_ID.has(lower)) {
      out.push(lower);
    } else if (lower.startsWith('kw:')) {
      const kw = sanitizeCustomKeyword(lower);
      if (kw.length >= 2) {
        out.push(`kw:${kw}`);
      }
    } else if (lower.startsWith('cpe:')) {
      out.push(lower);
    }
  }
  return Array.from(new Set(out)).slice(0, 30);
}

export interface StackMatchInput {
  description?: string | null;
  cpeVendors?: string[];
  cpeProducts?: string[];
  ghsaEcosystem?: string | null;
  ghsaPackage?: string | null;
}

/**
 * Evaluates a CVE, Advisory, or Briefing against the canonical Tech Stack catalog
 * and returns all matching stack IDs for fast indexed lookup in `cve_stack_tags`.
 */
export function matchTechStacks(input: StackMatchInput): string[] {
  const matched = new Set<string>();
  const vendors = new Set((input.cpeVendors ?? []).map((v) => v.toLowerCase()));
  const products = new Set((input.cpeProducts ?? []).map((p) => p.toLowerCase()));
  const eco = input.ghsaEcosystem?.toLowerCase().trim() ?? '';
  const pkg = input.ghsaPackage?.toLowerCase().trim() ?? '';
  const text = input.description ?? '';

  for (const stack of TECH_STACK_CATALOG) {
    let hit = false;

    if (!hit && stack.cpeProducts) {
      for (const prod of stack.cpeProducts) {
        if (products.has(prod)) {
          hit = true;
          break;
        }
      }
    }

    if (!hit && stack.cpeVendors) {
      for (const vendor of stack.cpeVendors) {
        // Avoid tagging all Microsoft/Google/Oracle products purely by vendor when product list is narrow
        if (vendor === 'microsoft' || vendor === 'google' || vendor === 'oracle' || vendor === 'f5') {
          continue;
        }
        if (vendors.has(vendor)) {
          hit = true;
          break;
        }
      }
    }

    if (!hit && eco && stack.ghsaEcosystems?.includes(eco)) {
      hit = true;
    }

    if (!hit && pkg && stack.ghsaPackages) {
      for (const prefix of stack.ghsaPackages) {
        if (pkg === prefix || (prefix.endsWith('/') && pkg.startsWith(prefix))) {
          hit = true;
          break;
        }
      }
    }

    if (!hit && text) {
      for (const pattern of stack.keywords) {
        if (pattern.test(text)) {
          hit = true;
          break;
        }
      }
    }

    if (hit) {
      matched.add(stack.id);
    }
  }

  return Array.from(matched);
}

export interface IocStackMatchInput {
  iocValue?: string | null;
  threatType?: string | null;
  malwareFamily?: string | null;
  tags?: string[];
  referenceUrl?: string | null;
}

const IOC_TAG_STACK_MAP: Array<{ pattern: RegExp; stackId: string }> = [
  { pattern: /\b(elf|mirai|gafgyt|kinsing|mozi|linux|bashlite|ssh|dropbear)\b/i, stackId: 'linux-kernel' },
  { pattern: /\b(macho|macos|osx|amos|poseidon|banshee|xcsset|acrstealer)\b/i, stackId: 'macos' },
  {
    pattern:
      /\b(exe|dll|msi|ps1|powershell|win32|win64|cobaltstrike|cobalt strike|lumma|redline|vidar|agenttesla|qakbot|emotet|dridex|trickbot|asyncrat|purerat|offloader|remcos|pikabot|icedid|bruteratel|havoc)\b/i,
    stackId: 'windows',
  },
  { pattern: /\b(sliver)\b/i, stackId: 'golang' },
  { pattern: /\b(amazon-aes|amazonaws\.com|ec2-)\b/i, stackId: 'aws' },
  { pattern: /(wp-content|wp-includes|xmlrpc\.php|\bwordpress\b)/i, stackId: 'wordpress' },
  { pattern: /(phpmyadmin|\.php\b|\blaravel\b)/i, stackId: 'php' },
  { pattern: /\b(docker|containerd)\b/i, stackId: 'docker' },
  { pattern: /\b(kubernetes|kubelet|k8s)\b/i, stackId: 'kubernetes' },
  { pattern: /\b(redis)\b/i, stackId: 'redis' },
  { pattern: /\b(fortinet|fortios|fortigate)\b/i, stackId: 'fortinet' },
  { pattern: /\b(ivanti)\b/i, stackId: 'ivanti' },
  { pattern: /\b(pan-os|globalprotect|paloalto)\b/i, stackId: 'paloalto' },
  { pattern: /\b(cisco)\b/i, stackId: 'cisco' },
  { pattern: /\b(vmware|esxi|vcenter)\b/i, stackId: 'vmware' },
];

/**
 * Matches an Indicator of Compromise (IOC) against the canonical Tech Stack catalog
 * using malware family, threat type, abuse.ch tags, and URL/payload patterns.
 */
export function matchIocTechStacks(input: IocStackMatchInput): string[] {
  const combined = [
    input.iocValue ?? '',
    input.threatType ?? '',
    input.malwareFamily ?? '',
    ...(input.tags ?? []),
    input.referenceUrl ?? '',
  ].join(' ');

  const matched = new Set<string>(matchTechStacks({ description: combined }));
  for (const rule of IOC_TAG_STACK_MAP) {
    if (rule.pattern.test(combined)) {
      matched.add(rule.stackId);
    }
  }
  return Array.from(matched);
}
