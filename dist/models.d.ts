import type { AdvisorConfig, AdvisorKind, Config } from "./config.js";
export interface ParsedModel {
    providerID: string;
    id: string;
    variant?: string;
}
export declare function parseModel(value: unknown): ParsedModel | undefined;
export declare function modelLabel(model: ParsedModel): string;
/**
 * Ordered model chain for an advisor consultation kind. The first entry is the
 * preferred model; the rest are fallbacks. Empty means "use OpenCode's default
 * model for this request".
 */
export declare function resolveAdvisorChain(advisor: AdvisorConfig, kind?: AdvisorKind): ParsedModel[];
/** Model configured for the security-advisor subagent, if any. */
export declare function advisorAgentModel(config: Config): ParsedModel | undefined;
/** Model configured for another agent (security, reviewer, pentester, fixer, threat_modeler, reverse_engineer). */
export declare function agentModel(config: Config, key: string): ParsedModel | undefined;
