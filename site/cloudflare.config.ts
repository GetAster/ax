export default {
  worker: {
    name: "aster-ax",
    compatibilityDate: "2026-10-21",
    workersDev: false,
    previewUrls: false,
    domains: ["ax.getaster.now"],
    // Preserve explicit HTML URLs; the preparer maps declared directory indexes.
    assets: { htmlHandling: "none", notFoundHandling: "404-page" },
    observability: { enabled: false },
  },
};
