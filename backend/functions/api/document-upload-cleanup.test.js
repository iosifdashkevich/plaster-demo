import test from "node:test";
import assert from "node:assert/strict";
import { cleanupExpiredDocumentUploads, cleanupOrphanedPublishedObjects } from "./document-upload-cleanup.js";

const item = {documentId:"11111111-1111-4111-8111-111111111111",
  versionId:"22222222-2222-4222-8222-222222222222",
  objectKey:"quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222"};

function fixture(overrides={}) {
  const calls={deleted:[],marked:[],fresh:0};
  const repository={
    listExpiredDocumentUploadIntents:async()=>[item],
    getExpiredDocumentUploadCleanupIntent:async()=>{calls.fresh++;return item;},
    markDocumentUploadExpired:async value=>{calls.marked.push(value);return {expired:true};},
    withDocumentPublicationLock:async(_key,operation)=>({locked:true,result:await operation()}),
    ...overrides
  };
  const storage={enabled:true,deleteObject:async value=>calls.deleted.push(value)};
  return {repository,storage,calls};
}

test("cleanup rechecks expiry under the version lock before deleting the exact quarantine object",async()=>{
  const {repository,storage,calls}=fixture();
  const result=await cleanupExpiredDocumentUploads({repository,storage,now:()=>new Date("2026-12-11T12:00:00.000Z")});
  assert.deepEqual(result,{candidates:1,deleted:1,skipped:0,failed:0,errors:[]});
  assert.equal(calls.fresh,1);
  assert.deepEqual(calls.deleted,[{objectKey:item.objectKey,privileged:true}]);
  assert.equal(calls.marked[0].documentId,item.documentId);
  assert.equal(calls.marked[0].versionId,item.versionId);
});

test("cleanup skips a candidate that is no longer pending or has not passed grace",async()=>{
  const {repository,storage,calls}=fixture({getExpiredDocumentUploadCleanupIntent:async()=>null});
  const result=await cleanupExpiredDocumentUploads({repository,storage});
  assert.equal(result.skipped,1);
  assert.equal(calls.deleted.length,0);
  assert.equal(calls.marked.length,0);
});

test("cleanup never deletes when the per-version lock is busy",async()=>{
  const {repository,storage,calls}=fixture({withDocumentPublicationLock:async()=>({locked:false})});
  const result=await cleanupExpiredDocumentUploads({repository,storage});
  assert.equal(result.skipped,1);
  assert.equal(calls.deleted.length,0);
});

test("cleanup rejects a quarantine key that does not match the candidate identity",async()=>{
  const {repository,storage,calls}=fixture({getExpiredDocumentUploadCleanupIntent:async()=>({...item,objectKey:"quarantine/33333333-3333-4333-8333-333333333333/44444444-4444-4444-8444-444444444444"})});
  const result=await cleanupExpiredDocumentUploads({repository,storage});
  assert.equal(result.failed,1);
  assert.equal(result.errors[0].code,"DOCUMENT_CLEANUP_OBJECT_KEY_INVALID");
  assert.equal(calls.deleted.length,0);
  assert.equal(calls.marked.length,0);
});

test("cleanup rejects malformed candidate identities without locking or deleting",async()=>{
  const {repository,storage,calls}=fixture({listExpiredDocumentUploadIntents:async()=>[{...item,documentId:"../other"}]});
  const result=await cleanupExpiredDocumentUploads({repository,storage});
  assert.equal(result.failed,1);
  assert.equal(result.errors[0].code,"DOCUMENT_CLEANUP_CANDIDATE_INVALID");
  assert.equal(calls.fresh,0);
  assert.equal(calls.deleted.length,0);
});

test("cleanup validates batch and grace bounds before querying the repository",async()=>{
  const {repository,storage,calls}=fixture();
  await assert.rejects(()=>cleanupExpiredDocumentUploads({repository,storage,limit:501}),/DOCUMENT_CLEANUP_BATCH_SIZE_INVALID/);
  await assert.rejects(()=>cleanupExpiredDocumentUploads({repository,storage,graceMinutes:0}),/DOCUMENT_CLEANUP_GRACE_INVALID/);
  assert.equal(calls.fresh,0);
});

test("cleanup records failure and can safely retry after an object deletion error",async()=>{
  const {repository,storage,calls}=fixture();
  storage.deleteObject=async()=>{const error=new Error("private bucket details must not be logged");error.code="STORAGE_TEMPORARY_FAILURE";throw error;};
  const result=await cleanupExpiredDocumentUploads({repository,storage});
  assert.equal(result.failed,1);
  assert.equal(result.errors[0].code,"STORAGE_TEMPORARY_FAILURE");
  assert.equal(calls.marked.length,0);
});

test("cleanup validates its audit clock before irreversible object deletion",async()=>{
  const {repository,storage,calls}=fixture();
  const result=await cleanupExpiredDocumentUploads({repository,storage,now:()=>new Date("invalid")});
  assert.equal(result.failed,1);
  assert.equal(result.errors[0].code,"DOCUMENT_CLEANUP_CLOCK_INVALID");
  assert.equal(calls.deleted.length,0);
  assert.equal(calls.marked.length,0);
});


test("published quarantine cleanup retries failed deletes and records success only afterward",async()=>{
  const candidate={documentId:item.documentId,versionId:item.versionId,objectKey:item.objectKey};
  const calls={deleted:[],marked:0};
  let fail=true;
  const repository={
    listPendingPublishedQuarantineCleanup:async()=>[candidate],
    getPendingPublishedQuarantineCleanup:async()=>candidate,
    markDocumentQuarantineCleanupComplete:async()=>{calls.marked++;return {cleaned:true};},
    withDocumentPublicationLock:async(_,operation)=>({locked:true,result:await operation()})
  };
  const storage={enabled:true,deleteObject:async value=>{calls.deleted.push(value);if(fail)throw Object.assign(new Error("temporary"),{code:"STORAGE_TEMPORARY_FAILURE"});}};
  const {cleanupPublishedDocumentQuarantine}=await import("./document-upload-cleanup.js");
  const first=await cleanupPublishedDocumentQuarantine({repository,storage});
  assert.equal(first.failed,1);
  assert.equal(calls.marked,0);
  fail=false;
  const second=await cleanupPublishedDocumentQuarantine({repository,storage});
  assert.equal(second.deleted,1);
  assert.equal(calls.marked,1);
  assert.equal(calls.deleted.length,2);
});

test("published quarantine cleanup rejects mismatched object keys and never deletes them",async()=>{
  const candidate={documentId:item.documentId,versionId:item.versionId,objectKey:item.objectKey};
  let deleted=0;
  const repository={
    listPendingPublishedQuarantineCleanup:async()=>[candidate],
    getPendingPublishedQuarantineCleanup:async()=>({...candidate,objectKey:"quarantine/33333333-3333-4333-8333-333333333333/44444444-4444-4444-8444-444444444444"}),
    markDocumentQuarantineCleanupComplete:async()=>({cleaned:true}),
    withDocumentPublicationLock:async(_,operation)=>({locked:true,result:await operation()})
  };
  const storage={enabled:true,deleteObject:async()=>{deleted++;}};
  const {cleanupPublishedDocumentQuarantine}=await import("./document-upload-cleanup.js");
  const result=await cleanupPublishedDocumentQuarantine({repository,storage});
  assert.equal(result.failed,1);
  assert.equal(result.errors[0].code,"DOCUMENT_CLEANUP_OBJECT_KEY_INVALID");
  assert.equal(deleted,0);
});


test("orphaned published object cleanup deletes only the exact queued private object",async()=>{
  const candidate={documentId:item.documentId,versionId:item.versionId,
    objectKey:`documents/${item.documentId}/${item.versionId}`};
  const calls={deleted:[],marked:[]};
  const repository={
    listPendingOrphanedPublishedObjects:async()=>[candidate],
    getPendingOrphanedPublishedObject:async()=>candidate,
    recordOrphanedPublishedObjectCleanupFailure:async()=>({recorded:true}),
    markOrphanedPublishedObjectCleaned:async value=>{calls.marked.push(value);return {cleaned:true};},
    withDocumentPublicationLock:async(_,operation)=>({locked:true,result:await operation()})
  };
  const storage={enabled:true,deleteOrphanedPublishedObject:async value=>calls.deleted.push(value)};
  const result=await cleanupOrphanedPublishedObjects({repository,storage,now:()=>new Date("2026-12-12T10:00:00.000Z")});
  assert.equal(result.deleted,1);
  assert.deepEqual(calls.deleted,[{objectKey:candidate.objectKey,privileged:true}]);
  assert.equal(calls.marked[0].actorSubject,"system:document-upload-cleanup");
});

test("orphaned published object cleanup records failed deletion for retry",async()=>{
  const candidate={documentId:item.documentId,versionId:item.versionId,
    objectKey:`documents/${item.documentId}/${item.versionId}`};
  let failures=0,marked=0;
  const repository={
    listPendingOrphanedPublishedObjects:async()=>[candidate],
    getPendingOrphanedPublishedObject:async()=>candidate,
    recordOrphanedPublishedObjectCleanupFailure:async()=>{failures++;return {recorded:true};},
    markOrphanedPublishedObjectCleaned:async()=>{marked++;return {cleaned:true};},
    withDocumentPublicationLock:async(_,operation)=>({locked:true,result:await operation()})
  };
  const storage={enabled:true,deleteOrphanedPublishedObject:async()=>{throw Object.assign(new Error("temporary"),{code:"STORAGE_TEMPORARY_FAILURE"});}};
  const result=await cleanupOrphanedPublishedObjects({repository,storage});
  assert.equal(result.failed,1);
  assert.equal(failures,1);
  assert.equal(marked,0);
});

test("orphaned published object cleanup rejects a mismatched storage key",async()=>{
  const candidate={documentId:item.documentId,versionId:item.versionId,objectKey:"documents/other/object"};
  let deleted=0;
  const repository={
    listPendingOrphanedPublishedObjects:async()=>[candidate],
    getPendingOrphanedPublishedObject:async()=>candidate,
    recordOrphanedPublishedObjectCleanupFailure:async()=>({recorded:true}),
    markOrphanedPublishedObjectCleaned:async()=>({cleaned:true}),
    withDocumentPublicationLock:async(_,operation)=>({locked:true,result:await operation()})
  };
  const storage={enabled:true,deleteOrphanedPublishedObject:async()=>{deleted++;}};
  const result=await cleanupOrphanedPublishedObjects({repository,storage});
  assert.equal(result.failed,1);
  assert.equal(deleted,0);
});
