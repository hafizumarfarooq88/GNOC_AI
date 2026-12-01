import "@testing-library/jest-dom/vitest";
import { cleanup, configure } from "@testing-library/react";
import { afterEach } from "vitest";

// Lazy routes (Monaco, the run console) can take over 1 s to load on a busy machine; the 1 s default
// made findBy/waitFor flaky under load (QA T5). Tests still fail if the element never appears.
configure({ asyncUtilTimeout: 5000 });

afterEach(() => {
  cleanup();
});

class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}

if (typeof globalThis.ResizeObserver === "undefined") {
  globalThis.ResizeObserver = ResizeObserverStub;
}
if (typeof Element.prototype.scrollIntoView === "undefined") {
  Element.prototype.scrollIntoView = () => {};
}
window.scrollTo = () => {};
