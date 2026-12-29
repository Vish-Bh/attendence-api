const net = require("node:net");

function ipv4ToNumber(address) {
  const normalized = address.startsWith("::ffff:")
    ? address.slice("::ffff:".length)
    : address;
  if (net.isIP(normalized) !== 4) return null;
  return normalized.split(".").reduce((value, octet) => value * 256 + Number(octet), 0);
}

function parseCidrs(cidrs) {
  return cidrs.map((value) => {
    const [address, prefixText, ...extra] = value.trim().split("/");
    const network = ipv4ToNumber(address);
    const prefix = prefixText === undefined ? 32 : Number(prefixText);
    if (extra.length || network === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
      throw new Error(`Invalid trusted client IPv4 CIDR: ${value}`);
    }
    return { network, prefix };
  });
}

function parseNetworkProfileCidrs(value) {
  const profiles = new Map();
  for (const mapping of value.split(";").map((entry) => entry.trim()).filter(Boolean)) {
    const separator = mapping.indexOf("=");
    if (separator <= 0 || separator === mapping.length - 1) {
      throw new Error(`Invalid network profile CIDR mapping: ${mapping}`);
    }

    const profile = mapping.slice(0, separator).trim();
    const cidrs = mapping.slice(separator + 1).split("|").map((entry) => entry.trim()).filter(Boolean);
    if (!/^[A-Za-z0-9 _-]+$/.test(profile) || profiles.has(profile) || cidrs.length === 0) {
      throw new Error(`Invalid network profile CIDR mapping: ${mapping}`);
    }
    const ranges = parseCidrs(cidrs);
    for (const existing of profiles.values()) {
      if (ranges.some((range) => existing.ranges.some((other) => cidrRangesOverlap(range, other)))) {
        throw new Error(`Network profile CIDRs must not overlap: ${profile}`);
      }
    }
    profiles.set(profile, { cidrs, ranges });
  }
  return profiles;
}

function cidrRangesOverlap(left, right) {
  const leftSize = 2 ** (32 - left.prefix);
  const rightSize = 2 ** (32 - right.prefix);
  const leftStart = Math.floor(left.network / leftSize) * leftSize;
  const rightStart = Math.floor(right.network / rightSize) * rightSize;
  return leftStart < rightStart + rightSize && rightStart < leftStart + leftSize;
}

function isAddressInCidrs(address, ranges) {
  const client = ipv4ToNumber(address || "");
  if (client === null) return false;
  return ranges.some(({ network, prefix }) => {
    const blockSize = 2 ** (32 - prefix);
    return Math.floor(client / blockSize) === Math.floor(network / blockSize);
  });
}

function isTrustedClient(address, ranges) {
  if (address === "127.0.0.1" || address === "::1") return true;
  return isAddressInCidrs(address, ranges);
}

function createNetworkGuard({
  trustedClientCidrs,
  getClientAddress = (req) => req.socket.remoteAddress,
} = {}) {
  if (!Array.isArray(trustedClientCidrs) || trustedClientCidrs.length === 0) {
    throw new Error("Trusted client CIDRs must be explicitly configured.");
  }
  const ranges = parseCidrs(trustedClientCidrs);
  return (req, res, next) => {
    if (!isTrustedClient(getClientAddress(req) || "", ranges)) {
      return res.status(403).json({ error: "Requests are only allowed from the trusted local network." });
    }
    next();
  };
}

module.exports = {
  createNetworkGuard,
  isAddressInCidrs,
  isTrustedClient,
  parseNetworkProfileCidrs,
  parseCidrs,
};
