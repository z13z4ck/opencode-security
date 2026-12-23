import { Model } from "@opencode/plugin";
export function parseModel(value) {
    if (typeof value === "string") {
        const text = value.trim();
        if (!text)
            return undefined;
        try {
            const parsed = Model.Ref.parse(text);
            return {
                providerID: String(parsed.providerID),
                id: String(parsed.id),
                ...(parsed.variant ? { variant: String(parsed.variant) } : {}),
            };
        }
        catch {
            const slash = text.indexOf("/");
            if (slash <= 0 || slash === text.length - 1)
                return undefined;
            const providerID = text.slice(0, slash);
            const rest = text.slice(slash + 1);
            const hash = rest.lastIndexOf("#");
            if (hash > 0 && hash < rest.length - 1) {
                return { providerID, id: rest.slice(0, hash), variant: rest.slice(hash + 1) };
            }
            return { providerID, id: rest };
        }
    }
    if (typeof value === "object" && value !== null) {
        const record = value;
        const providerID = typeof record.providerID === "string" ? record.providerID : record.provider;
        const id = typeof record.id === "string" ? record.id : record.model;
        if (typeof providerID === "string" && providerID && typeof id === "string" && id) {
            return {
                providerID,
                id,
                ...(typeof record.variant === "string" && record.variant ? { variant: record.variant } : {}),
            };
        }
    }
    return undefined;
}
export function modelLabel(model) {
    return `${model.providerID}/${model.id}${model.variant ? `#${model.variant}` : ""}`;
}
function add(candidates, seen, spec) {
    const parsed = parseModel(spec);
    if (!parsed)
        return;
    const key = modelLabel(parsed);
    if (seen.has(key))
        return;
    seen.add(key);
    candidates.push(parsed);
}
/**
 * Ordered model chain for an advisor consultation kind. The first entry is the
 * preferred model; the rest are fallbacks. Empty means "use OpenCode's default
 * model for this request".
 */
export function resolveAdvisorChain(advisor, kind = "general") {
    const candidates = [];
    const seen = new Set();
    add(candidates, seen, advisor.models[kind]);
    if (kind !== "general")
        add(candidates, seen, advisor.models.general);
    add(candidates, seen, advisor.model);
    for (const fallback of advisor.fallbacks)
        add(candidates, seen, fallback);
    return candidates;
}
/** Model configured for the security-advisor subagent, if any. */
export function advisorAgentModel(config) {
    return (parseModel(config.models.advisor) ??
        parseModel(config.advisor.models.general) ??
        parseModel(config.advisor.model));
}
/** Model configured for another agent (security, reviewer, pentester, fixer, threat_modeler, reverse_engineer). */
export function agentModel(config, key) {
    return parseModel(config.models[key]);
}
