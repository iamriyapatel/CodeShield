export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
export type Confidence = 'High' | 'Medium' | 'Low';
export type Language = 'auto' | 'typescript' | 'tsx';

export interface Finding {
  id: string;
  ruleId: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  file: string;
  line: number;
  /** The source line with comments and secret-like strings masked. */
  evidence: string;
  remediation: string;
}

export interface Coverage {
  /** 'partial' means some of the source could not be parsed, so rules may have missed it. */
  status: 'complete' | 'partial';
  grammar: 'typescript' | 'tsx';
  rulesRun: number;
  /** Line numbers where parsing first failed, capped. */
  unparsedLines: number[];
}

export interface AnalysisResult {
  posture: 'No known patterns found' | 'Incomplete' | 'Needs attention' | 'Critical';
  filesAnalyzed: number;
  findings: Finding[];
  coverage: Coverage;
}
