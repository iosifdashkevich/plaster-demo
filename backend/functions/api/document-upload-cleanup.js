const DEFAULT_GRACE_MINUTES = 15;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function validateInteger(value, minimum, maximum, code) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum)
    throw new Error(code);
  return value;
}

function isExpectedQuarantineKey(candidate, objectKey) {
  return typeof candidate?.documentId === "string" &&
    typeof candidate?.versionId === "string" &&
    UUID_PATTERN.test(candidate.documentId) &&
    UUID_PATTERN.test(candidate.versionId) &&
    objectKey === `quarantine/${candidate.documentId}/${candidate.versionId}`;
}

export async function cleanupExpiredDocumentUploads({
  repository,
  storage,
  limit = 100,
  graceMinutes = DEFAULT_GRACE_MINUTES,
  actorSubject = "system:document-upload-cleanup",
  now = () => new Date()
} = {}) {
  validateInteger(limit, 1, 500, "DOCUMENT_CLEANUP_BATCH_SIZE_INVALID");
  validateInteger(graceMinutes, 1, 1440, "DOCUMENT_CLEANUP_GRACE_INVALID");
  if (typeof actorSubject !== "string" || actorSubject.length < 1 || actorSubject.length > 200)
    throw new Error("DOCUMENT_CLEANUP_ACTOR_INVALID");
  if (typeof now !== "function") throw new Error("DOCUMENT_CLEANUP_CLOCK_INVALID");

  if (!repository || typeof repository.listExpiredDocumentUploadIntents !== "function" ||
      typeof repository.getExpiredDocumentUploadCleanupIntent !== "function" ||
      typeof repository.markDocumentUploadExpired !== "function" ||
      typeof repository.withDocumentPublicationLock !== "function")
    throw new Error("DOCUMENT_CLEANUP_REPOSITORY_NOT_CONFIGURED");
  if (storage?.enabled !== true || typeof storage.deleteObject !== "function")
    throw new Error("DOCUMENT_CLEANUP_STORAGE_NOT_CONFIGURED");

  const candidates = await repository.listExpiredDocumentUploadIntents({limit, graceMinutes});
  if (!Array.isArray(candidates)) throw new Error("DOCUMENT_CLEANUP_CANDIDATES_INVALID");
  const summary = {candidates:candidates.length,deleted:0,skipped:0,failed:0,errors:[]};
  for (const candidate of candidates) {
    try {
      if (!candidate || typeof candidate.documentId !== "string" ||
          typeof candidate.versionId !== "string" ||
          !UUID_PATTERN.test(candidate.documentId) || !UUID_PATTERN.test(candidate.versionId))
        throw new Error("DOCUMENT_CLEANUP_CANDIDATE_INVALID");
      const locked = await repository.withDocumentPublicationLock(candidate, async () => {
        // Re-check with the database clock after obtaining the same lock used by
        // upload completion and publication. A stale list result is never authority.
        const current = await repository.getExpiredDocumentUploadCleanupIntent({
          documentId:candidate.documentId,versionId:candidate.versionId,graceMinutes
        });
        if (!current) return {skipped:true};
        if (!isExpectedQuarantineKey(candidate, current.objectKey))
          throw new Error("DOCUMENT_CLEANUP_OBJECT_KEY_INVALID");
        const expirationTime = now();
        if (!(expirationTime instanceof Date) || !Number.isFinite(expirationTime.getTime()))
          throw new Error("DOCUMENT_CLEANUP_CLOCK_INVALID");
        await storage.deleteOrphanedPublishedObject({objectKey:current.objectKey,privileged:true});
        const marked = await repository.markDocumentUploadExpired({
          documentId:current.documentId,versionId:current.versionId,graceMinutes,actorSubject,expiredAt:expirationTime.toISOString()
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
        documentId:candidate?.documentId ?? null,versionId:candidate?.versionId ?? null,
        code:typeof error?.code==="string"&&/^[A-Z0-9_]{1,80}$/.test(error.code)?error.code:
          typeof error?.message==="string"&&/^[A-Z0-9_]{1,80}$/.test(error.message)?error.message:"DOCUMENT_CLEANUP_FAILED"
      });
    }
  }
  return Object.freeze({...summary,errors:Object.freeze(summary.errors)});
}

export async function cleanupPublishedDocumentQuarantine({
  repository, storage, limit=100,
  actorSubject="system:document-upload-cleanup",
  now=()=>new Date()
}={}) {
  validateInteger(limit,1,500,"DOCUMENT_CLEANUP_BATCH_SIZE_INVALID");
  if(typeof actorSubject!=="string"||actorSubject.length<1||actorSubject.length>200)
    throw new Error("DOCUMENT_CLEANUP_ACTOR_INVALID");
  if(typeof now!=="function") throw new Error("DOCUMENT_CLEANUP_CLOCK_INVALID");
  if(!repository||typeof repository.listPendingPublishedQuarantineCleanup!=="function"||
     typeof repository.getPendingPublishedQuarantineCleanup!=="function"||
     typeof repository.markDocumentQuarantineCleanupComplete!=="function"||
     typeof repository.withDocumentPublicationLock!=="function")
    throw new Error("DOCUMENT_CLEANUP_REPOSITORY_NOT_CONFIGURED");
  if(storage?.enabled!==true||typeof storage.deleteObject!=="function")
    throw new Error("DOCUMENT_CLEANUP_STORAGE_NOT_CONFIGURED");

  const candidates=await repository.listPendingPublishedQuarantineCleanup({limit});
  if(!Array.isArray(candidates)) throw new Error("DOCUMENT_CLEANUP_CANDIDATES_INVALID");
  const summary={candidates:candidates.length,deleted:0,skipped:0,failed:0,errors:[]};
  for(const candidate of candidates) {
    try {
      if(!candidate||typeof candidate.documentId!=="string"||typeof candidate.versionId!=="string"||
         !UUID_PATTERN.test(candidate.documentId)||!UUID_PATTERN.test(candidate.versionId))
        throw new Error("DOCUMENT_CLEANUP_CANDIDATE_INVALID");
      const expectedKey="quarantine/"+candidate.documentId+"/"+candidate.versionId;
      const locked=await repository.withDocumentPublicationLock(candidate,async()=>{
        const current=await repository.getPendingPublishedQuarantineCleanup(candidate);
        if(!current) return {skipped:true};
        if(current.objectKey!==expectedKey) throw new Error("DOCUMENT_CLEANUP_OBJECT_KEY_INVALID");
        const cleanedAt=now();
        if(!(cleanedAt instanceof Date)||!Number.isFinite(cleanedAt.getTime()))
          throw new Error("DOCUMENT_CLEANUP_CLOCK_INVALID");
        await storage.deleteOrphanedPublishedObject({objectKey:current.objectKey,privileged:true});
        const marked=await repository.markDocumentQuarantineCleanupComplete({
          documentId:current.documentId,versionId:current.versionId,actorSubject,cleanedAt:cleanedAt.toISOString()
        });
        if(!marked?.cleaned) throw new Error("DOCUMENT_CLEANUP_STATE_TRANSITION_FAILED");
        return {deleted:true};
      });
      if(locked?.locked===false) summary.skipped++;
      else if(locked?.result?.deleted) summary.deleted++;
      else summary.skipped++;
    } catch(error) {
      summary.failed++;
      summary.errors.push({
        documentId:candidate?.documentId??null,versionId:candidate?.versionId??null,
        code:typeof error?.code==="string"&&/^[A-Z0-9_]{1,80}$/.test(error.code)?error.code:
          typeof error?.message==="string"&&/^[A-Z0-9_]{1,80}$/.test(error.message)?error.message:"DOCUMENT_CLEANUP_FAILED"
      });
    }
  }
  return Object.freeze({...summary,errors:Object.freeze(summary.errors)});
}


export async function cleanupOrphanedPublishedObjects({
  repository,storage,limit=100,actorSubject="system:document-upload-cleanup",now=()=>new Date()
}={}) {
  validateInteger(limit,1,500,"DOCUMENT_CLEANUP_BATCH_SIZE_INVALID");
  if(typeof actorSubject!=="string"||actorSubject.length<1||actorSubject.length>200)
    throw new Error("DOCUMENT_CLEANUP_ACTOR_INVALID");
  if(typeof now!=="function") throw new Error("DOCUMENT_CLEANUP_CLOCK_INVALID");
  if(!repository||typeof repository.listPendingOrphanedPublishedObjects!=="function"||
     typeof repository.getPendingOrphanedPublishedObject!=="function"||
     typeof repository.markOrphanedPublishedObjectCleaned!=="function"||
     typeof repository.recordOrphanedPublishedObjectCleanupFailure!=="function"||
     typeof repository.withDocumentPublicationLock!=="function")
    throw new Error("DOCUMENT_CLEANUP_REPOSITORY_NOT_CONFIGURED");
  if(storage?.enabled!==true||typeof storage.deleteOrphanedPublishedObject!=="function")
    throw new Error("DOCUMENT_CLEANUP_STORAGE_NOT_CONFIGURED");
  const candidates=await repository.listPendingOrphanedPublishedObjects({limit});
  if(!Array.isArray(candidates)) throw new Error("DOCUMENT_CLEANUP_CANDIDATES_INVALID");
  const summary={candidates:candidates.length,deleted:0,skipped:0,failed:0,errors:[]};
  for(const candidate of candidates) {
    try {
      if(!candidate||typeof candidate.documentId!=="string"||typeof candidate.versionId!=="string"||
         !UUID_PATTERN.test(candidate.documentId)||!UUID_PATTERN.test(candidate.versionId)||
         candidate.objectKey!==`documents/${candidate.documentId}/${candidate.versionId}`)
        throw new Error("DOCUMENT_CLEANUP_CANDIDATE_INVALID");
      const locked=await repository.withDocumentPublicationLock(candidate,async()=>{
        const current=await repository.getPendingOrphanedPublishedObject(candidate);
        if(!current) return {skipped:true};
        if(current.objectKey!==`documents/${current.documentId}/${current.versionId}`)
          throw new Error("DOCUMENT_CLEANUP_OBJECT_KEY_INVALID");
        const deletedAt=now();
        if(!(deletedAt instanceof Date)||!Number.isFinite(deletedAt.getTime()))
          throw new Error("DOCUMENT_CLEANUP_CLOCK_INVALID");
        try {
          await storage.deleteObject({objectKey:current.objectKey,privileged:true});
        } catch(error) {
          await repository.recordOrphanedPublishedObjectCleanupFailure({
            objectKey:current.objectKey,
            errorCode:typeof error?.code==="string"&&/^[A-Z0-9_]{1,80}$/.test(error.code)?error.code:"DOCUMENT_CLEANUP_FAILED",
            attemptedAt:deletedAt.toISOString()
          });
          throw error;
        }
        const marked=await repository.markOrphanedPublishedObjectCleaned({
          objectKey:current.objectKey,actorSubject,cleanedAt:deletedAt.toISOString()
        });
        if(!marked?.cleaned) throw new Error("DOCUMENT_CLEANUP_STATE_TRANSITION_FAILED");
        return {deleted:true};
      });
      if(locked?.locked===false) summary.skipped++;
      else if(locked?.result?.deleted) summary.deleted++;
      else summary.skipped++;
    } catch(error) {
      summary.failed++;
      summary.errors.push({
        documentId:candidate?.documentId??null,versionId:candidate?.versionId??null,
        code:typeof error?.code==="string"&&/^[A-Z0-9_]{1,80}$/.test(error.code)?error.code:
          typeof error?.message==="string"&&/^[A-Z0-9_]{1,80}$/.test(error.message)?error.message:"DOCUMENT_CLEANUP_FAILED"
      });
    }
  }
  return Object.freeze({...summary,errors:Object.freeze(summary.errors)});
}
