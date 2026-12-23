import type { AdvisorKind, Config } from "./config.js";
export type AgentAccess = "full" | "read-only" | "advisor" | "reverse-engineer";
export interface AgentSpec {
    key: string;
    id: string;
    name: string;
    description: string;
    mode: "primary" | "subagent" | "all";
    access: AgentAccess;
    system: string;
}
export declare function agentSpecs(config: Config): AgentSpec[];
export interface SkillSpec {
    id: string;
    name: string;
    description: string;
    content: string;
}
export declare const SKILLS: SkillSpec[];
export interface CommandSpec {
    name: string;
    description: string;
    agent?: string;
    template: string;
    fallback: string;
}
export declare const COMMANDS: CommandSpec[];
export declare function buildAdvisorPrompt(kind: AdvisorKind, question: string, context?: string): string;
export declare function buildPolicyInjection(config: Config): string;
export declare function buildStatusText(config: Config, info: {
    lastScan?: {
        at: number;
        findings: number;
        counts: Record<string, number>;
        root: string;
    };
    consults: number;
    lastConsult?: {
        at: number;
        kind: string;
        model: string;
        ok: boolean;
    };
}): string;
