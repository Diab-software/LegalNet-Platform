"use strict";

const esbuild = require("esbuild-wasm");

(async () => {
  try {
    await esbuild.initialize();

    const result = await esbuild.build({
      entryPoints: ["wallet-app/src/main.js"],
      outfile: "wallet-app/dist/app.js",
      bundle: true,
      platform: "browser",
      format: "iife",
      target: ["es2020"],
      minify: true,
      logLevel: "warning"
    });

    console.log("Wallet browser build: PASS");
    console.log("Warnings:", result.warnings.length);
  } catch (error) {
    console.error("Wallet browser build: FAILED");
    console.error(error.message);

    if (error.errors) {
      for (const item of error.errors) {
        console.error(item.text);
      }
    }

    process.exitCode = 1;
  } finally {
    esbuild.stop();
  }
})();
