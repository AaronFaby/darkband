export type TaskOptions = { priority?: 'low' | 'normal' | 'high' | 'urgent'; due?: string; after?: string };
export const priorities: readonly string[];
export function validTaskOptions(value: unknown): value is TaskOptions;
export function taskHeader(status: string, options?: TaskOptions): string;
export function parseTask(content: string): (TaskOptions & { status: string; to: string; text: string }) | undefined;
export function deadline(due?: string, now?: number): 'overdue' | 'due_soon' | undefined;
export function allowsTaskChange(status: string, sender: string, recipient: string, requester: string, assignee: string): boolean;
