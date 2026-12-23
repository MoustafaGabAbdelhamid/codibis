import type { Severity as Level } from "../types";

/** Colour never stands alone: the word is always next to it. */
export function Severity({ level }: { level: Level }) {
  return (
    <span className="severity">
      <span className={`dot fill-${level.toLowerCase()}`} aria-hidden="true" />
      {level}
    </span>
  );
}
