import { registerHooks } from "node:module";

registerHooks({
	resolve(specifier, context, nextResolve) {
		try {
			return nextResolve(specifier, context);
		} catch (err) {
			if (specifier.startsWith(".") && err?.code === "ERR_MODULE_NOT_FOUND") {
				return nextResolve(`${specifier}.ts`, context);
			}
			throw err;
		}
	},
});
