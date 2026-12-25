# Checklists

## Web app

These points are also tested automatically with a real browser: `cd web`, then `npm run e2e`.

| Check | Expected |
|---|---|
| Upload `samples/demo/corner-shop.zip` | Score 0/100, grade F, 3 files, 25 problems, a note about README.md |
| Upload a single `.py`, `.c` or `.js` file | The problems of this file |
| Choose another language | Only files of that language are scanned |
| Click a row | The file opens at this line, the attack path appears in the margin and on the right |
| Filter and sort | The table changes, **Clear filters** brings everything back |
| **Fix it** | The change is shown first. **Keep my code** changes nothing, **Apply the fix** removes the problem |
| Fix Code Injection | A yellow box explains what the program will accept |
| Fix a whole file, then Ctrl+Z | The fixes are applied and can be undone |
| Choose **JavaScript** and type the second example of the [demo script](demo-script.md) | Cross-Site Scripting is marked, and **Fix it** adds the escaping |
| Type a problem | It is marked after half a second and disappears when it is fixed |
| **Report** | HTML, JSON and SARIF can be saved, **Before and after** compares two scans |
| Dark and Large text | Both are remembered, Large text also changes the report |
| Upload a file that is too large or not supported | A clear message, no error |
| Stop the server | One message. After starting it again the page continues, and the code is still there |

## VS Code

Also tested automatically: `cd web`, then `node e2e/vscode.mjs`. It uses its own temporary profile.

| Check | Expected |
|---|---|
| Open `samples/project/vulnerable/app.py` | Squiggles, and "Codibis 0 F" in the status bar |
| Hover over a problem | Name, CWE, severity, confidence, explanation, attack path and the secure version |
| Ctrl+. on a problem | "Apply secure fix" and "Suppress this finding" |
| Apply the fix | The line changes and the squiggle disappears |
| Suppress | A comment `# sca-ignore: CWE-...` is added and the squiggle disappears |
| "Codibis: Scan Workspace" | The Problems panel shows all files |
| "Codibis: Open Security Report" | The report opens inside VS Code |
| Stop the server and type | Status "Codibis offline" and one message with the way to start it |
| Start the server again | The extension continues within 10 seconds |

JavaScript files are scanned too. This was tried by hand in a real VS Code: the squiggle appears and the quick fix is applied.

## Before you hand it in

* [ ] Team names, course and date are filled in: cover of the report, slide 1
* [ ] The line "Use of AI" on the cover of the report says what your course asks for
* [ ] The demo was rehearsed twice with a timer
* [ ] The demo is recorded, following [demo-script.md](demo-script.md), and saved as `docs/demo-recording.mp4`. Or use the finished [demo-video.mp4](demo-video.mp4) as the backup
* [ ] The zip files and the recording are on a USB stick
* [ ] The project was started once on the computer of the demo, following the README. So far it was tested in a new folder on one computer only
* [ ] Code, report, slides and recording are handed in, and the repository is on GitHub if your course wants that
