import type { Plugin } from "@opencode/plugin";
import type { ReaConfig } from "./config.js";
type Ctx = Plugin.Context;
export interface ReaToolContext {
    sessionID?: string;
    agent?: string;
    messageID?: string;
    id?: string;
    signal?: AbortSignal;
}
export interface ReaExecResult {
    code: number;
    stdout: string;
    stderr: string;
}
export type ReaExecutor = (command: string, args: string[], options: {
    timeout: number;
    signal?: AbortSignal;
}) => Promise<ReaExecResult>;
export interface ReaStatus {
    targetVersion: string;
    nodeVersion: string;
    nodeSupported: boolean;
    registered: boolean;
    disabled: boolean;
    state?: string;
    cliVersion?: string;
}
export declare function isReaNodeSupported(version?: string): boolean;
export declare function getReaStatus(ctx: Ctx, config: ReaConfig, executor?: ReaExecutor, signal?: AbortSignal): Promise<ReaStatus>;
export declare function formatReaStatus(status: ReaStatus): string;
export declare function setupRea(ctx: Ctx, config: ReaConfig, context: ReaToolContext, executor?: ReaExecutor): Promise<{
    content: string;
}>;
export {};
