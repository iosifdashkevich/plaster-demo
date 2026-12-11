const DEFAULT_GRACE_MINUTES = 15;

export async function cleanupExpiredDocumentUploads({
  repository,
  storage,
  limit = 100,
  graceMinutes = DEFAULT_GRACE_MINUTES,
  actorSubject = "system:document-upload-cleanup",
  now = () => new Date()
} = {}) {
  if (!repository || typeof repository.listExpiredDocumentUploadIntents !== "function" ||
      typeof repository.getExpiredDocumentUploadCleanupIntent !== "function" ||
      typeof repository.markDocumentUploadExpired !== "function" ||
      typeof repository.withDocumentPublicationLock !== "function")
    throw new Error("DOCUMENT_CLEANUP_REPOSITORY_NOT_CONFIGURED");
  if (storage?.enabled !== true || typeof storage.deleteObject !== "function")
    throw new Error("DOCUMENT_CLEANUP_STORAGE_NOT_CONFIGURED");
  const candidates = await repository.listExpiredDocumentUploadIntents({limit, graceMinutes});
  const summary = {candidates:candidates.length,deleted:0,skipped:0,failed:0,errors:[]};
  for (const candidate of candidates) {
    try {
      const locked = await repository.withDocumentPublicationLock(candidate, async () => {
        // Re-check with the database clock after obtaining the same lock used by
        // upload completion and publication. A stale list result is never authority.
        const current = await repository.getExpiredDocumentUploadCleanupIntent({
          documentId:candidate.documentId,versionId:candidate.versionId,graceMinutes
        });
        if (!current) return {skipped:true};
        if (typeof current.objectKey !== "string" ||
            !current.objectKey.startsWith("quarantine/") ||
            current.objectKey.split("/").length !== 3)
          throw new Error("DOCUMENT_CLEANUP_OBJECT_KEY_INVALID");
        await storage.deleteObject({objectKey:current.objectKey,privileged:true});
        const marked = await repository.markDocumentUploadExpired({
          documentId:current.documentId,versionId:current.versionId,graceMinutes,actorSubject,expiredAt:now().toISOString()
        });
        if (!marked?.expired) throw new Error("DOCUMENT_CLEANUP_STATE_TRANSITION_FAILED");
        return {deleted:true};
      });
      if (locked?.locked === false) summary.skipped++;
      else if (locked?.result?.deleted) summary.deleted++;
      else summary.skipped++;
    } catch (error) {
      summary.failed++;
      summary.errors.push({
        documentId:candidate.documentId,versionId:candidate.versionId,
        code:typeof error?.code==="string"&&/^[A-Z0-9_]{1,80}$/.test(error.code)?error.code:"DOCUMENT_CLEANUP_FAILED"
      });
    }
  }
  return Object.freeze({...summary,errors:Object.freeze(summary.errors)});
}
