// Tailwind v3 config for the web dashboard's stylesheet (stealthops/resources/web.css).
// The pages are Python f-strings: Tailwind scans these files for class names.
// Rebuild with:  python scripts/build_css.py   (needs the Tailwind v3 standalone CLI)
module.exports = {
  content: ["./stealthops/web_render.py", "./stealthops/web_ui.py"],
  theme: { extend: {} },
  plugins: [],
};
