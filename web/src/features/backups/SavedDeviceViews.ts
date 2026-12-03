const DB_NAME = "gai_portal_device_views";
const STORE_NAME = "device_saved_views";
const DB_VERSION = 1;

export interface SavedDeviceFilters {
  site: string;
  platform: string;
  role: string;
  search: string;
  driftOnly: boolean;
}

export interface SavedDeviceView {
  id: string;
  name: string;
  createdAt: string;
  filters: SavedDeviceFilters;
}

const memoryFallback = new Map<string, SavedDeviceView[]>();

export function clearInMemoryDeviceSavedViews(): void {
  memoryFallback.clear();
}

function keyFor(username: string): string {
  return `${username}:devices`;
}

function hasIndexedDb(): boolean {
  return typeof indexedDB !== "undefined" && typeof indexedDB.open === "function";
}

function openViewsDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB open failed"));
  });
}

export async function loadDeviceSavedViews(username: string): Promise<SavedDeviceView[]> {
  const key = keyFor(username || "anonymous");
  if (!hasIndexedDb()) {
    return [...(memoryFallback.get(key) ?? [])];
  }
  try {
    const db = await openViewsDb();
    return await new Promise<SavedDeviceView[]>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readonly");
      const req = tx.objectStore(STORE_NAME).get(key);
      req.onsuccess = () => {
        const raw = req.result as SavedDeviceView[] | undefined;
        resolve(Array.isArray(raw) ? raw : []);
      };
      req.onerror = () => reject(req.error ?? new Error("IndexedDB read failed"));
    });
  } catch {
    return [...(memoryFallback.get(key) ?? [])];
  }
}

async function writeDeviceSavedViews(
  username: string,
  views: SavedDeviceView[],
): Promise<SavedDeviceView[]> {
  const key = keyFor(username || "anonymous");
  memoryFallback.set(key, [...views]);
  if (!hasIndexedDb()) {
    return views;
  }
  try {
    const db = await openViewsDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      const req = tx.objectStore(STORE_NAME).put(views, key);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error ?? new Error("IndexedDB write failed"));
    });
  } catch {
    // In-memory fallback already updated
  }
  return views;
}

export async function saveDeviceView(
  username: string,
  view: SavedDeviceView,
): Promise<SavedDeviceView[]> {
  const current = await loadDeviceSavedViews(username);
  const filtered = current.filter((v) => v.id !== view.id);
  return writeDeviceSavedViews(username, [view, ...filtered]);
}

export async function deleteDeviceView(
  username: string,
  id: string,
): Promise<SavedDeviceView[]> {
  const current = await loadDeviceSavedViews(username);
  return writeDeviceSavedViews(
    username,
    current.filter((v) => v.id !== id),
  );
}
