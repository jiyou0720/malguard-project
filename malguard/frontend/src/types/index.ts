export interface ScoreBreakdown {
  label:    string;
  score:    number;
  category: string;
}

export interface YaraMatch {
  rule:        string;
  description: string;
  severity:    string;
  tags:        string[];
  mitre:       string[];
}

export interface IocData {
  ip:        string[];
  domain:    string[];
  url:       string[];
  email:     string[];
  file_path: string[];
  registry:  string[];
  mutex:     string[];
  hash:      { md5: string[]; sha256: string[] };
}

export interface MaliciousIoc {
  type:   string;
  value:  string;
  reason: string;
}

export interface VtResult {
  malicious:      number;
  suspicious:     number;
  undetected:     number;
  total_engines:  number;
  detection_rate: number;
  threat_label:   string;
  detections:     { engine: string; category: string; result: string }[];
}

export interface AnalysisResult {
  analysisId:     number;
  status:         "PENDING" | "RUNNING" | "COMPLETED" | "FAILED";
  riskScore:      number | null;
  riskLevel:      "CLEAN" | "LOW" | "MEDIUM" | "HIGH" | "UNKNOWN";
  malwareType:    string;
  aiSummary:      string | null;
  scoreBreakdown: ScoreBreakdown[] | null;
  mitreAttackIds: string[];
  staticAnalysis: {
    file_size:          number;
    is_pe:              boolean;
    is_packed:          boolean;
    suspicious_imports: string[];
    suspicious_strings: string[];
    sections:           { name: string; entropy: number; size: number }[];
  } | null;
  yaraResult: {
    matches:        YaraMatch[];
    matched_count:  number;
    severity_max:   string;
  } | null;
  iocResult: {
    iocs:          IocData;
    total_count:   number;
    malicious_iocs: MaliciousIoc[];
  } | null;
  vtResult:     VtResult | null;
  behaviorLogs: { actionType: string; detail: string; riskWeight: number; timestamp: string }[];
  networkLogs:  { ip: string; domain: string; protocol: string; isMalicious: boolean }[];
  analysisTime: string;
  completedAt:  string | null;
}

export interface HistoryItem {
  sampleId:    number;
  filename:    string;
  sha256:      string;
  uploadTime:  string;
  status?:     string;
  riskScore?:  number;
  riskLevel?:  string;
  malwareType?: string;
}
