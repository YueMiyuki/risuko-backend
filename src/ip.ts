const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function parseIpv4Octets(text: string): number[] | null {
	const match = IPV4_RE.exec(text);
	if (!match) {
		return null;
	}
	const octets = match.slice(1).map(Number);
	return octets.every((n) => n >= 0 && n <= 255) ? octets : null;
}

function expandIpv6(ip: string): number[] | null {
	const lower = ip.toLowerCase();
	const parts = lower.split("::");
	if (parts.length > 2) {
		return null;
	}
	const parseSide = (
		side: string,
		allowIpv4Suffix: boolean,
	): number[] | null => {
		if (!side) {
			return [];
		}
		const segments = side.split(":");
		const groups: number[] = [];
		for (let i = 0; i < segments.length; i += 1) {
			const seg = segments[i];
			if (allowIpv4Suffix && i === segments.length - 1 && seg.includes(".")) {
				const octets = parseIpv4Octets(seg);
				if (!octets) {
					return null;
				}
				groups.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
			} else if (/^[0-9a-f]{1,4}$/.test(seg)) {
				groups.push(Number.parseInt(seg, 16));
			} else {
				return null;
			}
		}
		return groups;
	};

	const leading = parseSide(parts[0], parts.length === 1);
	const trailing = parts.length === 2 ? parseSide(parts[1], true) : [];
	if (!leading || !trailing) {
		return null;
	}
	if (parts.length === 1) {
		return leading.length === 8 ? leading : null;
	}
	const gap = 8 - leading.length - trailing.length;
	if (gap < 1) {
		return null;
	}
	return [...leading, ...Array<number>(gap).fill(0), ...trailing];
}

function ipv4FromGroups(hi: number, lo: number): string {
	return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

export function ipRateKey(ip: string): string {
	const trimmed = ip.trim();
	if (!trimmed.includes(":")) {
		return trimmed;
	}
	const groups = expandIpv6(trimmed);
	if (!groups) {
		return trimmed;
	}
	if (
		groups[0] === 0 &&
		groups[1] === 0 &&
		groups[2] === 0 &&
		groups[3] === 0 &&
		groups[4] === 0 &&
		groups[5] === 0xffff
	) {
		return ipv4FromGroups(groups[6], groups[7]);
	}
	if (
		groups[0] === 0x0064 &&
		groups[1] === 0xff9b &&
		groups[2] === 0 &&
		groups[3] === 0 &&
		groups[4] === 0 &&
		groups[5] === 0
	) {
		return `64:ff9b::${ipv4FromGroups(groups[6], groups[7])}`;
	}
	return `${groups
		.slice(0, 4)
		.map((group) => group.toString(16))
		.join(":")}::/64`;
}
