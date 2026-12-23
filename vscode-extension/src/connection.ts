// Remembers whether the backend is reachable and keeps checking while it is not.

export const RETRY_INTERVAL_MS = 10_000;

export interface ConnectionEvents {
  lost(): void;
  restored(): void;
}

export class Connection {
  private timer: NodeJS.Timeout | undefined;

  constructor(
    private readonly check: () => Promise<boolean>,
    private readonly events: ConnectionEvents,
    private readonly intervalMs = RETRY_INTERVAL_MS,
  ) {}

  get isOffline(): boolean {
    return this.timer !== undefined;
  }

  /** Reports the loss only once, until the backend has been reachable again. */
  failed(): void {
    if (this.isOffline) return;
    this.timer = setInterval(() => void this.retry(), this.intervalMs);
    this.events.lost();
  }

  succeeded(): void {
    if (!this.isOffline) return;
    this.reset();
    this.events.restored();
  }

  async retry(): Promise<void> {
    if (await this.check()) this.succeeded();
  }

  reset(): void {
    clearInterval(this.timer);
    this.timer = undefined;
  }
}
