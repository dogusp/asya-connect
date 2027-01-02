// The terminal's colour schemes, as in the table of docs/DESIGN.md ("The terminal's colour schemes").
// c: black, red, green, yellow, blue, magenta, cyan, white, then the same bright.
export const schemes = {
  "Graphite dark": { ours: true, bg: "#0d0f12", fg: "#d7dce4", cursor: "#d7dce4", sel: "#203f5f", on: "#e6e9ef", c: ["#4a5361", "#f15e5f", "#36c888", "#feca6e", "#62a9ef", "#c792ea", "#4fc1d6", "#c9cfd8", "#7a8394", "#ff8080", "#5fe0a4", "#ffe08a", "#8cc4ff", "#dbb2f7", "#7fd8e8", "#ffffff"] },
  "Graphite light": { ours: true, bg: "#f8f9fb", fg: "#232831", cursor: "#232831", sel: "#bfd2e6", on: "#232831", c: ["#232831", "#a11620", "#146c43", "#84550b", "#005db9", "#8a3aa8", "#0b6c80", "#565d6a", "#3a414c", "#c0262f", "#0e7f4d", "#9a6400", "#1a6fd1", "#9c45bd", "#087e94", "#6b7381"] },
  "High contrast light": { ours: true, bg: "#ffffff", fg: "#000000", cursor: "#000000", sel: "#000000", on: "#ffffff", c: ["#000000", "#a11620", "#0b5232", "#663f00", "#004a94", "#6f2a8a", "#07525f", "#4a5361", "#3a414c", "#a91c28", "#0c6340", "#754900", "#0055aa", "#7f3399", "#085f6e", "#4f5763"] },
  "High contrast dark": { ours: true, bg: "#000000", fg: "#ffffff", cursor: "#ffffff", sel: "#ffffff", on: "#000000", c: ["#767676", "#ff8080", "#36c888", "#feca6e", "#62a9ef", "#c792ea", "#4fc1d6", "#d9d9d9", "#a6a6a6", "#ffa8a8", "#7cf0b6", "#ffe7a8", "#a8d2ff", "#e3c4fb", "#9be8f5", "#ffffff"] },
  "Solarized dark": { bg: "#002b36", fg: "#839496", cursor: "#839496", sel: "#073642", on: "#93a1a1", c: ["#073642", "#dc322f", "#859900", "#b58900", "#268bd2", "#d33682", "#2aa198", "#eee8d5", "#002b36", "#cb4b16", "#586e75", "#657b83", "#839496", "#6c71c4", "#93a1a1", "#fdf6e3"] },
  "Solarized light": { bg: "#fdf6e3", fg: "#657b83", cursor: "#657b83", sel: "#eee8d5", on: "#586e75", c: ["#073642", "#dc322f", "#859900", "#b58900", "#268bd2", "#d33682", "#2aa198", "#eee8d5", "#002b36", "#cb4b16", "#586e75", "#657b83", "#839496", "#6c71c4", "#93a1a1", "#fdf6e3"] },
  "Gruvbox dark": { bg: "#282828", fg: "#ebdbb2", cursor: "#ebdbb2", sel: "#504945", on: "#ebdbb2", c: ["#282828", "#cc241d", "#98971a", "#d79921", "#458588", "#b16286", "#689d6a", "#a89984", "#928374", "#fb4934", "#b8bb26", "#fabd2f", "#83a598", "#d3869b", "#8ec07c", "#ebdbb2"] },
  "Gruvbox light": { bg: "#fbf1c7", fg: "#3c3836", cursor: "#3c3836", sel: "#ebdbb2", on: "#3c3836", c: ["#fbf1c7", "#cc241d", "#98971a", "#d79921", "#458588", "#b16286", "#689d6a", "#7c6f64", "#928374", "#9d0006", "#79740e", "#b57614", "#076678", "#8f3f71", "#427b58", "#3c3836"] },
  "Nord": { bg: "#2e3440", fg: "#d8dee9", cursor: "#d8dee9", sel: "#434c5e", on: "#d8dee9", c: ["#3b4252", "#bf616a", "#a3be8c", "#ebcb8b", "#81a1c1", "#b48ead", "#88c0d0", "#e5e9f0", "#4c566a", "#bf616a", "#a3be8c", "#ebcb8b", "#81a1c1", "#b48ead", "#8fbcbb", "#eceff4"] },
  "Tango dark": { bg: "#2e3436", fg: "#d3d7cf", cursor: "#d3d7cf", sel: "#555753", on: "#eeeeec", c: ["#2e3436", "#cc0000", "#4e9a06", "#c4a000", "#3465a4", "#75507b", "#06989a", "#d3d7cf", "#555753", "#ef2929", "#8ae234", "#fce94f", "#729fcf", "#ad7fa8", "#34e2e2", "#eeeeec"] },
  "Tango light": { bg: "#eeeeec", fg: "#2e3436", cursor: "#2e3436", sel: "#d3d7cf", on: "#2e3436", c: ["#2e3436", "#cc0000", "#4e9a06", "#c4a000", "#3465a4", "#75507b", "#06989a", "#d3d7cf", "#555753", "#ef2929", "#8ae234", "#fce94f", "#729fcf", "#ad7fa8", "#34e2e2", "#eeeeec"] },
};
/** Red to magenta on the scheme's own background, for the list of schemes. */
export const strip = (name) => {
  const s = schemes[name];
  return `<span class="row" style="background:${s.bg};border:1px solid var(--border);border-radius:4px;padding:4px 5px;gap:3px">${[s.fg, ...s.c.slice(1, 6)].map((c) => `<span style="width:9px;height:9px;border-radius:2px;background:${c}"></span>`).join("")}</span>`;
};
