export type AdvisorMode = "advisory" | "required" | "off";
export type AdvisorRole = "read-only" | "full";
export type GuardMode = "ask" | "deny" | "off";
export type ModelSpec = string | {
    providerID?: string;
    id?: string;
    provider?: string;
    model?: string;
    variant?: string;
};
export interface AdvisorConfig {
    enabled: boolean;
    mode: AdvisorMode;
    role: AdvisorRole;
    model?: ModelSpec;
    models: Record<string, ModelSpec>;
    fallbacks: ModelSpec[];
    redactSecrets: boolean;
    maxContextChars: number;
}
export interface GuardConfig {
    enabled: boolean;
    mode: GuardMode;
    sensitiveReads: boolean;
    extraPatterns: string[];
}
export interface ScannerConfig {
    maxFileBytes: number;
    maxFiles: number;
    maxFindings: number;
    skipDirs: string[];
    external: string[];
}
export interface PolicyConfig {
    inject: boolean;
}
export interface ReaConfig {
    enabled: boolean;
    version: string;
}
export interface Config {
    advisor: AdvisorConfig;
    guard: GuardConfig;
    scanner: ScannerConfig;
    policy: PolicyConfig;
    rea: ReaConfig;
    /** Per-agent model overrides (advisor, security, reviewer, pentester, fixer, threat_modeler, reverse_engineer). */
    models: Record<string, ModelSpec>;
}
export declare const ADVISOR_KINDS: readonly ["general", "review", "threat_model", "exploit", "triage", "fix", "reverse_engineer"];
export type AdvisorKind = (typeof ADVISOR_KINDS)[number];
export declare function normalizeConfig(raw: unknown): Config;
