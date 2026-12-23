/** The engine counts characters, the editor counts UTF-16 units. An emoji is one character but two units. */
export function toUtf16(line: string, column: number): number {
  let units = 0;
  let characters = 0;
  for (const character of line) {
    if (characters >= column) break;
    units += character.length;
    characters += 1;
  }
  return units;
}
