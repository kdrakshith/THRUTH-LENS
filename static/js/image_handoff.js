// Keep the user's most recently selected image available between TruthLens pages.
// IndexedDB stores the original File/Blob without converting or recompressing it.
(function () {
  const DB_NAME = 'truthlens-image-handoff';
  const STORE_NAME = 'selected-image';

  function openDb() {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, 1);
      request.onupgradeneeded = () => {
        if (!request.result.objectStoreNames.contains(STORE_NAME)) {
          request.result.createObjectStore(STORE_NAME);
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  async function withStore(mode, action) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction(STORE_NAME, mode);
      const request = action(transaction.objectStore(STORE_NAME));
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
      transaction.oncomplete = () => db.close();
      transaction.onerror = () => {
        db.close();
        reject(transaction.error);
      };
    });
  }

  window.truthLensStoreSelectedImage = (file) => withStore('readwrite', store =>
    store.put({ blob: file, name: file.name, type: file.type, lastModified: file.lastModified }, 'current')
  );

  window.truthLensGetSelectedImage = async () => {
    const saved = await withStore('readonly', store => store.get('current'));
    if (!saved) return null;
    return new File([saved.blob], saved.name, {
      type: saved.type || saved.blob.type,
      lastModified: saved.lastModified || Date.now()
    });
  };

  window.truthLensClearSelectedImage = () => withStore('readwrite', store => store.delete('current'));
})();
