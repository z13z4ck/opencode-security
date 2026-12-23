export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export interface ScanFinding {
    rule: string;
    category: string;
    severity: Severity;
    confidence: Confidence;
    title: string;
    message: string;
    remediation: string;
    file: string;
    line: number;
    evidence: string;
    cwe?: string;
    owasp?: string;
}
export interface ManifestInfo {
    file: string;
    ecosystem: string;
    audit: string;
}
export interface ExternalResult {
    command: string;
    ok: boolean;
    output: string;
}
export interface ScanResult {
    root: string;
    scannedFiles: number;
    skippedFiles: number;
    truncated: boolean;
    findings: ScanFinding[];
    manifests: ManifestInfo[];
    external: ExternalResult[];
    durationMs: number;
}
export interface ScanOptions {
    maxFileBytes?: number;
    maxFiles?: number;
    maxFindings?: number;
    skipDirs?: string[];
    external?: string[];
    runExternal?: boolean;
    signal?: AbortSignal;
}
export declare function sortFindings(findings: ScanFinding[]): ScanFinding[];
export declare function summarizeFindings(findings: ScanFinding[]): Record<Severity, number>;
export declare function scanWorkspace(rootInput: string, options?: ScanOptions): Promise<ScanResult>;
export declare function formatMarkdown(result: ScanResult, title?: string): string;
export declare function formatJson(result: ScanResult): string;
export declare function formatSarif(result: ScanResult): string;
