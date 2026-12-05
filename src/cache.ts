const CACHE_URL_BASE = "https://risuko-sync.internal/cache/";

function cooldownRequest(key: string): Request {
	const cacheUrl = new URL(`${CACHE_URL_BASE}${encodeURIComponent(key)}`);
	return new Request(cacheUrl.toString(), { method: "GET" });
}

export async function checkCooldown(
	key: string,
	ttlSeconds: number,
): Promise<boolean> {
	if (typeof caches === "undefined") {
		return false;
	}
	try {
		const cache = caches.default;
		const cacheKey = cooldownRequest(key);
		const cached = await cache.match(cacheKey);
		if (cached) {
			return true;
		}
		const response = new Response("1", {
			headers: {
				"Cache-Control": `s-maxage=${ttlSeconds}`,
				"Content-Type": "text/plain",
			},
		});
		await cache.put(cacheKey, response);
	} catch (err) {
		console.error(
			JSON.stringify({
				event: "cache_cooldown_error",
				error: err instanceof Error ? err.message : String(err),
			}),
		);
	}
	return false;
}

export async function clearCooldown(key: string): Promise<void> {
	if (typeof caches === "undefined") {
		return;
	}
	try {
		await caches.default.delete(cooldownRequest(key));
	} catch (err) {
		console.error(
			JSON.stringify({
				event: "cache_cooldown_clear_error",
				error: err instanceof Error ? err.message : String(err),
			}),
		);
	}
}
