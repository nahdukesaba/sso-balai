import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const source = readFileSync(new URL("./widget_handler.go", import.meta.url), "utf8");
const script = source.split("const appSwitcherWidgetScript = `")[1].split("`;")[0].replace(/`\s*$/, "");

for (const [width, height] of [[240, 480], [320, 640], [375, 667], [768, 1024], [1280, 720], [640, 240]]) {
  for (const align of ["left", "right"]) {
    test(`panel stays inside ${width}x${height}, align=${align}`, () => {
      let Component;
      const registry = { get: () => undefined, define: (_name, component) => { Component = component; } };
      const panel = { style: {}, getBoundingClientRect() {
        return { width: parseFloat(this.style.width), height: Math.min(500, parseFloat(this.style.maxHeight)) };
      } };
      let rect = { left: 0, right: 44, top: 0, bottom: 44 };
      const trigger = { getBoundingClientRect: () => rect };
      class Element {
        attachShadow() { this.shadowRoot = { getElementById: id => id === "panel" ? panel : trigger }; }
        getAttribute(name) { return name === "align" ? align : ""; }
      }
      runInNewContext(script, { window: { customElements: registry, innerHeight: height }, customElements: registry,
        document: { documentElement: { clientWidth: width } }, HTMLElement: Element, URL });
      const widget = new Component();
      widget._open = true;
      for (const position of [{ left: 0, right: 44, top: 0, bottom: 44 },
        { left: width - 44, right: width, top: height - 44, bottom: height }]) {
        rect = position;
        widget._positionPanel();
        const size = panel.getBoundingClientRect();
        assert.ok(parseFloat(panel.style.left) >= 8);
        assert.ok(parseFloat(panel.style.left) + size.width <= width - 8);
        assert.ok(parseFloat(panel.style.top) >= 8);
        assert.ok(parseFloat(panel.style.top) + size.height <= height - 8);
      }
    });
  }
}

for (const base of ["https://sso.example", "http://localhost:8082", "http://sso-balai.test:8082"]) {
  test(`all five managed tiles start SSO through ${base}`, () => {
    let Component;
    const grid = { innerHTML: "", querySelectorAll: () => [] };
    const registry = { get: () => undefined, define: (_name, component) => { Component = component; } };
    class Element {
      attachShadow() { this.shadowRoot = { getElementById: () => grid }; }
      getAttribute(name) { return name === "sso-url" ? base : ""; }
    }
    runInNewContext(script, { window: { customElements: registry }, customElements: registry, document: {}, HTMLElement: Element, URL });
    const widget = new Component();
    const codes = ["silapet", "klinik_pkp", "arsiparis", "kompu", "sijabu"];
    widget._apps = codes.map(code => ({ code, name: code, launchUrl: `https://${code}.example/` }));
    widget._renderGrid();
    for (const code of codes) {
      assert.ok(grid.innerHTML.includes(`href="${base}/portal/launch?app=${code}"`), grid.innerHTML);
    }
  });
}
