export interface DangerousMatch {
    rule: string;
    reason: string;
}
export declare function detectDangerousCommand(command: string, extraPatterns?: string[]): DangerousMatch | undefined;
export declare function isSensitivePath(filePath: string): boolean;
/** Redact a line for display as evidence, without leaking the matched value. */
export declare function trimEvidence(line: string, max?: number): string;
