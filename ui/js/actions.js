import { call } from "./api.js";
import { toast } from "./util.js";

// Start a scan from anywhere and jump to its results screen.
export async function startScan(kind, path) {
  try {
    const id = await call("start_scan", kind, path ?? null);
    location.hash = `#/scan/${id}`;
  } catch (e) {
    toast(`Couldn't start the scan: ${e.message || e}`);
  }
}

export async function scanPickedFiles() {
  const paths = await call("pick_files");
  if (!paths?.length) return;
  const id = await call("scan_files", paths);
  location.hash = `#/scan/${id}`;
}
