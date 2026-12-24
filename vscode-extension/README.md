# Codibis for VS Code

Finds security problems in Python, C (including `.h` files) and JavaScript while you type. Each finding is underlined,
explained on hover with its attack path, and can be fixed with a quick fix that the backend verifies first,
or suppressed with an `sca-ignore` comment.

The extension needs the Codibis backend. **Your code is sent to the address in `codibis.backendUrl`.**

## Install

    code --install-extension codibis-1.1.0.vsix

Or in VS Code: Extensions view, "..." menu, "Install from VSIX...".

## Commands

- Codibis: Scan Workspace (`.py`, `.c`, `.h`, `.js`, `.mjs`, `.cjs`, `.jsx`; up to 500 files, 1 MB each, 10 MB in total)
- Codibis: Open Security Report (last workspace scan, otherwise the current file)
- Codibis: Scan Current File
- Codibis: Next Finding
- Codibis: Start Backend

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `codibis.backendUrl` | `http://127.0.0.1:8000` | Backend address, http or https. User setting only. |
| `codibis.liveMode` | `true` | Scan while typing. When off, scan on save. |
| `codibis.minimumSeverity` | `Low` | Hide less severe findings. |
| `codibis.startCommand` | `sca serve` | Run by "Start Backend" in your home folder. User setting only. |

## When the backend is offline

The status bar shows "Codibis offline" and one message appears. Choose "Start backend" (or run `sca serve`
yourself). The extension checks again every 10 seconds and rescans the open files once the backend answers.

"Start backend" only works if the terminal finds `sca`. If you installed Codibis into a virtual environment, put
the full path into `codibis.startCommand`:

    C:\Codibis\.venv\Scripts\sca.exe serve

If the path contains a space, PowerShell needs `& "C:\My projects\Codibis\.venv\Scripts\sca.exe" serve`.

## Build

Testing needs Node 20 or later; packaging needs Node 22 or later (required by `@vscode/vsce`).

    npm ci
    npm run check
    npm test
    npm run package
