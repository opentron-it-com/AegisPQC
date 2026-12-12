import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { IPC_DISPATCH_COMMAND, IPC_EVENT_CHANNEL } from "../contract";
import type { IpcCommands, IpcEvent } from "../contract";

export function call<K extends keyof IpcCommands>(
  name: K,
  ...args: Parameters<IpcCommands[K]>
): Promise<ReturnType<IpcCommands[K]>> {
  return invoke<ReturnType<IpcCommands[K]>>(IPC_DISPATCH_COMMAND, { name, args: args[0] ?? null });
}

export function subscribe(handler: (event: IpcEvent) => void): Promise<UnlistenFn> {
  return listen<IpcEvent>(IPC_EVENT_CHANNEL, (e) => handler(e.payload));
}