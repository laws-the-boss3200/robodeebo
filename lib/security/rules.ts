// Signature rules for payload inspection. Each rule is pure data so it can be
// shared verbatim between the Next.js edge/node runtime and Convex functions.

export type ThreatCategory =
  | "sqli"
  | "xss"
  | "path_traversal"
  | "command_injection"
  | "ssrf"
  | "prototype_pollution"
  | "template_injection"
  | "nosql_injection"
  | "ldap_injection"
  | "xxe"
  | "log4shell"
  | "obfuscation"
  | "oversize"
  | "anomaly";

export type Severity = "low" | "medium" | "high" | "critical";

export interface Rule {
  id: string;
  category: ThreatCategory;
  severity: Severity;
  description: string;
  pattern: RegExp;
}

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  low: 10,
  medium: 25,
  high: 50,
  critical: 80,
};

export const RULES: Rule[] = [
  // ---- SQL injection ----
  { id: "SQLI-001", category: "sqli", severity: "high", description: "Tautology (OR 1=1 style)",
    pattern: /\b(or|and)\s+['"`]?(\w+)['"`]?\s*(=|like)\s*['"`]?\2\b/i },
  { id: "SQLI-002", category: "sqli", severity: "critical", description: "UNION-based extraction",
    pattern: /\bunion\b(\s+all)?\s+select\b/i },
  { id: "SQLI-003", category: "sqli", severity: "high", description: "Stacked destructive query",
    pattern: /;\s*(drop|truncate|alter|delete|insert|update|create|exec|shutdown)\s+/i },
  { id: "SQLI-004", category: "sqli", severity: "high", description: "Time-based blind injection",
    pattern: /\b(sleep|pg_sleep|benchmark|waitfor\s+delay)\s*\(|waitfor\s+delay\s+'/i },
  { id: "SQLI-005", category: "sqli", severity: "medium", description: "Comment terminator after quote",
    pattern: /['"`]\s*(--|#|\/\*)/ },
  { id: "SQLI-006", category: "sqli", severity: "high", description: "Schema enumeration",
    pattern: /\b(information_schema|sysobjects|pg_catalog|sqlite_master)\b/i },

  // ---- Cross-site scripting ----
  { id: "XSS-001", category: "xss", severity: "critical", description: "Script tag",
    pattern: /<\s*script\b[^>]*>/i },
  { id: "XSS-002", category: "xss", severity: "critical", description: "Inline event handler",
    pattern: /<[^>]+\s(on[a-z]+)\s*=\s*['"]?[^'">]+/i },
  { id: "XSS-003", category: "xss", severity: "high", description: "javascript: / vbscript: URI",
    pattern: /(javascript|vbscript|livescript)\s*:/i },
  { id: "XSS-004", category: "xss", severity: "medium", description: "Dangerous embedding tag",
    pattern: /<\s*(iframe|object|embed|svg|math|base|meta|link)\b[^>]*>/i },
  { id: "XSS-005", category: "xss", severity: "medium", description: "data:text/html URI",
    pattern: /data:\s*text\/html/i },
  { id: "XSS-006", category: "xss", severity: "medium", description: "DOM sink access",
    pattern: /\b(document\.(cookie|domain|write)|window\.location|innerHTML|eval\s*\(|new\s+Function\s*\()/i },

  // ---- Path traversal ----
  { id: "PATH-001", category: "path_traversal", severity: "high", description: "Directory traversal sequence",
    pattern: /(\.\.[\/\\]){2,}|(\.\.[\/\\])+(etc|windows|boot|proc|var|usr)\b/i },
  { id: "PATH-002", category: "path_traversal", severity: "critical", description: "Sensitive system file",
    pattern: /\/etc\/(passwd|shadow|hosts)|\b(win\.ini|boot\.ini)\b|\/proc\/self\/environ|\.ssh\/id_rsa|(^|[\/\\=])\.env(\.local|\.production)?$/im },
  { id: "PATH-003", category: "path_traversal", severity: "high", description: "Encoded traversal",
    pattern: /(%2e%2e|%252e%252e|\.\.%2f|\.\.%5c|%c0%ae)/i },

  // ---- Command injection ----
  { id: "CMD-001", category: "command_injection", severity: "critical", description: "Shell metacharacter + command",
    pattern: /(;|\|\|?|&&|`|\$\()\s*(cat|ls|id|whoami|uname|curl|wget|nc|ncat|bash|sh|zsh|python[23]?|perl|php|ruby|powershell|cmd(\.exe)?|rm|chmod|chown)\b/i },
  { id: "CMD-002", category: "command_injection", severity: "critical", description: "Reverse shell pattern",
    pattern: /(\/dev\/tcp\/|bash\s+-i\s*>&|nc\s+(-e|-c)\s|mkfifo\s+\/tmp)/i },

  // ---- SSRF ----
  { id: "SSRF-001", category: "ssrf", severity: "critical", description: "Cloud metadata endpoint",
    pattern: /(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254)/i },
  { id: "SSRF-002", category: "ssrf", severity: "high", description: "Internal address in URL",
    pattern: /\b(https?|gopher|dict|file|ftp):\/\/(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1?\]|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)/i },
  { id: "SSRF-003", category: "ssrf", severity: "high", description: "Dangerous URL scheme",
    pattern: /\b(gopher|dict|file|jar|netdoc):\/\//i },

  // ---- Prototype pollution ----
  { id: "PROTO-001", category: "prototype_pollution", severity: "high", description: "__proto__ / constructor.prototype key",
    pattern: /(__proto__|constructor\s*[\[.]\s*['"]?prototype)/i },

  // ---- Template injection ----
  { id: "SSTI-001", category: "template_injection", severity: "high", description: "Server-side template expression",
    pattern: /(\{\{\s*[^}]*(\d+\s*\*\s*\d+|config|self|request|__class__|lipsum|cycler)[^}]*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=?\s*[^%]+%>|#\{[^}]+\})/i },

  // ---- NoSQL injection ----
  { id: "NOSQL-001", category: "nosql_injection", severity: "high", description: "Mongo operator injection",
    pattern: /["']?\$(where|ne|gt|gte|lt|lte|regex|nin|or|and|expr|function)["']?\s*:/i },

  { id: "NOSQL-002", category: "nosql_injection", severity: "high", description: "Mongo operator used as object key",
    pattern: /^\$(where|ne|eq|gt|gte|lt|lte|regex|nin|in|or|and|nor|not|expr|function|exists|elemMatch)$/i },

  // ---- LDAP injection ----
  { id: "LDAP-001", category: "ldap_injection", severity: "medium", description: "LDAP filter manipulation",
    pattern: /\*\)\s*\(\s*[|&!]|\)\(\s*(uid|cn|objectclass)\s*=\s*\*/i },

  // ---- XXE ----
  { id: "XXE-001", category: "xxe", severity: "critical", description: "External entity declaration",
    pattern: /<!\s*(doctype|entity)[^>]*(system|public)\s+['"]/i },

  // ---- Log4Shell / JNDI ----
  { id: "JNDI-001", category: "log4shell", severity: "critical", description: "JNDI lookup",
    pattern: /\$\{\s*(jndi|\$\{[^}]*\}j)[^}]*:/i },
  { id: "JNDI-002", category: "log4shell", severity: "critical", description: "Nested lookup obfuscation",
    pattern: /\$\{[^}]*\$\{\s*(lower|upper|::-|env|sys|date|base64)[^}]*\}/i },
];
