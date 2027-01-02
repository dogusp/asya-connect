// G1: main.png on Windows 11: Windows' own buttons, flush with the top right corner.
import { window } from "../kit/kit.mjs";

export default `<div data-lint>${window({ os: "windows" })}</div>`;
