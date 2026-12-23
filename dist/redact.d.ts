export interface RedactResult {
    text: string;
    count: number;
}
/** Redact common secret shapes from text before it leaves the local session. */
export declare function redactSecrets(text: string): RedactResult;
/** Truncate long text on a line boundary, keeping the head and tail. */
export declare function clampText(text: string, maxChars: number): {
    text: string;
    truncated: boolean;
};
