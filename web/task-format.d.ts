export type TaskOptions = { priority?: 'low' | 'normal' | 'high' | 'urgent'; due?: string; after?: string };
export const priorities: readonly string[];
export function validTaskOptions(value: unknown, demo?: boolean): value is TaskOptions;
export function taskHeader(status: string, options?: TaskOptions): string;
export function parseTask(content: string, demo?: boolean): (TaskOptions & { status: string; to: string; text: string }) | undefined;
export function deadline(due?: string, now?: number): 'overdue' | 'due_soon' | undefined;
export function allowsTaskChange(status: string, sender: string, recipient: string, requester: string, assignee: string): boolean;
export function closedTask(task: { status: string }): boolean;
export function taskBlocker<S extends string>(task: { id: string; status: S; after?: string },
  tasks: ReadonlyMap<string, { status: S }>): S | 'missing' | undefined;
