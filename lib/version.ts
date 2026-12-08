import packageJson from "../package.json";

export const CERTSCOPE_VERSION = packageJson.version;
export const CERTSCOPE_REVISION = process.env.CERTSCOPE_BUILD_REVISION || "unknown";
