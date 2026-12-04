export function ipRateKey(ip: string): string {
	if (!ip.includes(":")) {
		return ip;
	}
	const [head, tail] = ip.toLowerCase().split("::");
	const leading = head ? head.split(":") : [];
	const trailing = tail ? tail.split(":") : [];
	const gap = tail === undefined ? 0 : 8 - leading.length - trailing.length;
	const groups = [
		...leading,
		...Array(Math.max(gap, 0)).fill("0"),
		...trailing,
	];
	return `${groups
		.slice(0, 4)
		.map((group) => group.replace(/^0+(?=.)/, ""))
		.join(":")}::/64`;
}
