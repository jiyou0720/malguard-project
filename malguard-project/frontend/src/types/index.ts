export interface AnalysisResult {
  analysisId:    number;
  status:        "PENDING" | "RUNNING" | "COMPLETED" | "FAILED";
  riskScore:     number | null;
  riskLevel:     "CLEAN" | "LOW" | "MEDIUM" | "HIGH" | "UNKNOWN";
  malwareType:   string;
  aiSummary:     string | null;
  mitreAttackIds: string[];
  staticAnalysis: {
    file_size:          number;
    is_pe:              boolean;
    is_packed:          boolean;
    suspicious_imports: string[];
    suspicious_strings: string[];
    sections:           { name: string; entropy: number; size: number }[];
  } | null;
  behaviorLogs: {
    actionType: string;
    detail:     string;
    riskWeight: number;
    timestamp:  string;
  }[];
  networkLogs: {
    ip:          string;
    domain:      string;
    protocol:    string;
    isMalicious: boolean;
  }[];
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
