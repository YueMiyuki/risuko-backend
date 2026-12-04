const CACHE_URL_BASE = "https://risuko-sync.internal/cache/";

export async function checkCooldown(
	key: string,
	ttlSeconds: number,
	waitUntil?: (promise: Promise<unknown>) => void,
): Promise<boolean> {
	const cacheUrl = new URL(`${CACHE_URL_BASE}${encodeURIComponent(key)}`);
	const cacheKey = new Request(cacheUrl.toString(), { method: "GET" });
	const cache = caches.default;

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
	const putPromise = cache.put(cacheKey, response);
	if (waitUntil) {
		waitUntil(putPromise);
	} else {
		await putPromise;
	}
	return false;
}
