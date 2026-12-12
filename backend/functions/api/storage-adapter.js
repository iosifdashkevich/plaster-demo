import { createHash } from "node:crypto";
const DEFAULT_UPLOAD_TTL_SECONDS = 120;
const MIN_UPLOAD_TTL_SECONDS = 60;
const MAX_UPLOAD_TTL_SECONDS = 300;
const MAX_DOCUMENT_BYTES = 15 * 1024 * 1024;
const ALLOWED_CONTENT_TYPES = new Set(["application/pdf","image/jpeg","image/png","image/webp"]);
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
function storageError(code) { const error = new Error(code); error.code = code; return error; }
function isObjectNotFound(error) { return error?.$metadata?.httpStatusCode === 404 || error?.name === "NotFound" || error?.name === "NoSuchKey" || error?.code === "NotFound" || error?.code === "NoSuchKey"; }
function detectContentTypeFromSignature(bytes) {
  if (!Buffer.isBuffer(bytes)) return null;
  if (bytes.subarray(0,5).toString("ascii") === "%PDF-") return "application/pdf";
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "image/jpeg";
  if (bytes.length >= 8 && bytes.subarray(0,8).equals(Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]))) return "image/png";
  if (bytes.length >= 12 && bytes.subarray(0,4).toString("ascii") === "RIFF" &&
      bytes.subarray(8,12).toString("ascii") === "WEBP") return "image/webp";
  return null;
}
function validUuid(value) { return typeof value === "string" && UUID_PATTERN.test(value); }
function validObjectKey(value, prefix) { if (typeof value !== "string") return false; const parts=value.split("/"); return parts.length===3 && parts[0]===prefix && validUuid(parts[1]) && validUuid(parts[2]); }
function validateTtl(value, fallback=DEFAULT_UPLOAD_TTL_SECONDS) { const ttl=value??fallback; if(!Number.isInteger(ttl)||ttl<MIN_UPLOAD_TTL_SECONDS||ttl>MAX_UPLOAD_TTL_SECONDS) throw storageError("STORAGE_TTL_OUT_OF_RANGE"); return ttl; }

/** Fail-closed adapter used until a private bucket, credentials and scanner are configured. */
export function createDisabledDocumentStorageAdapter(reason="STORAGE_NOT_CONFIGURED") {
  const unavailable=async()=>{throw storageError(reason);};
  return Object.freeze({enabled:false,createQuarantineUpload:unavailable,inspectQuarantineObject:unavailable,readQuarantineObject:unavailable,hashQuarantineObject:unavailable,promoteQuarantinedObject:unavailable,createPrivateDownloadUrl:unavailable,deleteObject:unavailable,deleteOrphanedPublishedObject:unavailable});
}

/**
 * S3-compatible adapter. SDK commands and presign functions are injected so
 * the API remains provider-neutral and testable without cloud credentials.
 * Authorization remains the API/policy layer's responsibility.
 */
export function createS3CompatibleDocumentStorageAdapter({client,bucket,commands,presignPutObject,presignGetObject,clock=()=>new Date(),serverSideEncryption="AES256",readTimeoutMs=30_000,enabled=false}={}) {
  if(!enabled) return createDisabledDocumentStorageAdapter();
  if(!Number.isInteger(readTimeoutMs)||readTimeoutMs<1000||readTimeoutMs>120000) throw storageError("STORAGE_READ_TIMEOUT_INVALID");
  if(!client?.send||typeof bucket!=="string"||!bucket.trim()||typeof commands?.PutObjectCommand!=="function"||typeof commands?.HeadObjectCommand!=="function"||typeof commands?.GetObjectCommand!=="function"||typeof commands?.DeleteObjectCommand!=="function"||typeof commands?.CopyObjectCommand!=="function"||typeof presignPutObject!=="function"||typeof presignGetObject!=="function") throw storageError("STORAGE_ADAPTER_DEPENDENCIES_REQUIRED");

  async function createQuarantineUpload({documentId,versionId,contentType,contentLength,authorized,expiresInSeconds}={}) {
    if(authorized!==true) throw storageError("STORAGE_UPLOAD_FORBIDDEN");
    if(!validUuid(documentId)||!validUuid(versionId)) throw storageError("STORAGE_OBJECT_ID_INVALID");
    if(!ALLOWED_CONTENT_TYPES.has(contentType)) throw storageError("STORAGE_CONTENT_TYPE_UNSUPPORTED");
    if(!Number.isSafeInteger(contentLength)||contentLength<1||contentLength>MAX_DOCUMENT_BYTES) throw storageError("STORAGE_CONTENT_LENGTH_INVALID");
    const ttl=validateTtl(expiresInSeconds), objectKey=`quarantine/${documentId}/${versionId}`;
    const command=new commands.PutObjectCommand({Bucket:bucket,Key:objectKey,ContentType:contentType,ContentLength:contentLength,IfNoneMatch:"*",...(serverSideEncryption?{ServerSideEncryption:serverSideEncryption}:{})});
    const url=await presignPutObject(client,command,{expiresIn:ttl});
    if(typeof url!=="string"||!url.startsWith("https://")) throw storageError("STORAGE_PRESIGN_FAILED");
    return Object.freeze({objectKey,uploadUrl:url,expiresAt:new Date(clock().getTime()+ttl*1000).toISOString(),requiredHeaders:Object.freeze({"content-type":contentType,"if-none-match":"*"})});
  }
  async function inspectQuarantineObject({objectKey,expectedContentLength}={}) {
    if(!validObjectKey(objectKey,"quarantine")) throw storageError("STORAGE_OBJECT_KEY_INVALID");
    const result=await client.send(new commands.HeadObjectCommand({Bucket:bucket,Key:objectKey}));
    if(!Number.isSafeInteger(result?.ContentLength)||result.ContentLength<1||result.ContentLength>MAX_DOCUMENT_BYTES||(expectedContentLength!=null&&result.ContentLength!==expectedContentLength)) throw storageError("STORAGE_OBJECT_LENGTH_MISMATCH");
    return Object.freeze({contentLength:result.ContentLength,contentType:typeof result.ContentType==="string"?result.ContentType:null,checksumSha256:typeof result.ChecksumSHA256==="string"?result.ChecksumSHA256:null});
  }
  async function readPrivateObject({objectKey,authorized,allowedPrefix}={}) {
    if (authorized !== true) throw storageError("STORAGE_SCAN_READ_FORBIDDEN");
    if (!validObjectKey(objectKey,allowedPrefix)) throw storageError("STORAGE_OBJECT_KEY_INVALID");
    const controller = new AbortController();
    let body = null;
    const timeoutError = storageError("STORAGE_READ_TIMEOUT");
    const timer = setTimeout(() => {
      controller.abort(timeoutError);
      if (typeof body?.destroy === "function" && !body.destroyed) body.destroy(timeoutError);
    }, readTimeoutMs);
    let result;
    try {
      result = await client.send(new commands.GetObjectCommand({Bucket:bucket,Key:objectKey}), { abortSignal: controller.signal });
      body = result?.Body;
      if (!body || typeof body[Symbol.asyncIterator] !== "function") throw storageError("STORAGE_OBJECT_STREAM_UNAVAILABLE");
    } catch (error) {
      clearTimeout(timer);
      if (controller.signal.aborted) throw timeoutError;
      throw error;
    }
    return (async function* boundedBody() {
      try {
        for await (const chunk of body) {
          if (controller.signal.aborted) throw timeoutError;
          yield chunk;
        }
        if (controller.signal.aborted) throw timeoutError;
      } catch (error) {
        if (controller.signal.aborted) throw timeoutError;
        throw error;
      } finally {
        clearTimeout(timer);
        if (controller.signal.aborted && typeof body?.destroy === "function" && !body.destroyed) body.destroy(timeoutError);
      }
    })();
  }
  async function readQuarantineObject({objectKey,authorized}={}) {
    return readPrivateObject({objectKey,authorized,allowedPrefix:"quarantine"});
  }
  async function hashPrivateObject(objectKey,allowedPrefix) {
    const digest = createHash("sha256");
    let byteLength = 0;
    let signature = Buffer.alloc(0);
    for await (const chunk of await readPrivateObject({objectKey,authorized:true,allowedPrefix})) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      byteLength += bytes.length;
      if (byteLength > MAX_DOCUMENT_BYTES) throw storageError("STORAGE_CONTENT_LENGTH_INVALID");
      if (signature.length < 12) signature = Buffer.concat([signature,bytes.subarray(0,12-signature.length)]);
      digest.update(bytes);
    }
    if (byteLength < 1) throw storageError("STORAGE_OBJECT_STREAM_UNAVAILABLE");
    const detectedContentType = detectContentTypeFromSignature(signature);
    if (!detectedContentType) throw storageError("STORAGE_FILE_SIGNATURE_UNSUPPORTED");
    return Object.freeze({sha256Hex:digest.digest("hex"),contentLength:byteLength,detectedContentType});
  }
  async function hashQuarantineObject({objectKey,expectedContentLength,authorized}={}) {
    if(authorized!==true) throw storageError("STORAGE_SCAN_READ_FORBIDDEN");
    const inspected=await inspectQuarantineObject({objectKey,expectedContentLength});
    const digest=await hashPrivateObject(objectKey,"quarantine");
    if(digest.contentLength!==inspected.contentLength) throw storageError("STORAGE_OBJECT_LENGTH_MISMATCH");
    if(!ALLOWED_CONTENT_TYPES.has(inspected.contentType)) throw storageError("STORAGE_CONTENT_TYPE_UNSUPPORTED");
    if(digest.detectedContentType!==inspected.contentType) throw storageError("STORAGE_CONTENT_TYPE_MISMATCH");
    return Object.freeze({sha256Hex:digest.sha256Hex,contentLength:digest.contentLength,contentType:digest.detectedContentType});
  }
  async function promoteQuarantinedObject({sourceObjectKey,destinationObjectKey,authorized,scanStatus,reviewStatus,expectedContentLength,expectedSha256Hex}={}) {
    if(authorized!==true) throw storageError("STORAGE_PROMOTION_FORBIDDEN");
    if(!["clean","not_scanned"].includes(scanStatus)||reviewStatus!=="approved") throw storageError("STORAGE_DOCUMENT_NOT_RELEASED");
    if(!/^[0-9a-f]{64}$/.test(expectedSha256Hex||"")) throw storageError("STORAGE_SCAN_DIGEST_REQUIRED");
    if(!validObjectKey(sourceObjectKey,"quarantine")||!validObjectKey(destinationObjectKey,"documents")) throw storageError("STORAGE_OBJECT_KEY_INVALID");
    const sourceParts=sourceObjectKey.split("/"), destinationParts=destinationObjectKey.split("/");
    if(sourceParts[1]!==destinationParts[1]||sourceParts[2]!==destinationParts[2]) throw storageError("STORAGE_OBJECT_ID_MISMATCH");
    const source=await inspectQuarantineObject({objectKey:sourceObjectKey,expectedContentLength});
    const sourceDigest=await hashPrivateObject(sourceObjectKey,"quarantine");
    if(sourceDigest.contentLength!==source.contentLength||sourceDigest.sha256Hex!==expectedSha256Hex||sourceDigest.detectedContentType!==source.contentType)
      throw storageError("STORAGE_SCAN_DIGEST_MISMATCH");
    const verifyDestination = destination => {
      if(destination?.ContentLength!==source.contentLength||
        (source.contentType!==null&&destination?.ContentType!==source.contentType)||
        (source.checksumSha256!==null&&destination?.ChecksumSHA256!==source.checksumSha256)) {
        throw storageError("STORAGE_PROMOTION_VERIFICATION_FAILED");
      }
      return destination;
    };
    // A previous attempt may have copied the immutable version before its DB
    // transaction committed. Reuse only an exact matching private object.
    // Any other HEAD error is propagated; it must never be mistaken for absence.
    try {
      const existing=await client.send(new commands.HeadObjectCommand({Bucket:bucket,Key:destinationObjectKey}));
      verifyDestination(existing);
      const existingDigest=await hashPrivateObject(destinationObjectKey,"documents");
      if(existingDigest.contentLength!==source.contentLength||existingDigest.sha256Hex!==expectedSha256Hex||existingDigest.detectedContentType!==source.contentType)
        throw storageError("STORAGE_PROMOTION_VERIFICATION_FAILED");
      return Object.freeze({objectKey:destinationObjectKey,sourceObjectKey,contentLength:existing.ContentLength,sourceRetained:true,alreadyPromoted:true});
    } catch(error) {
      if(error?.code==="STORAGE_PROMOTION_VERIFICATION_FAILED" || !isObjectNotFound(error)) throw error;
    }
    const copySource=encodeURIComponent(bucket)+"/"+sourceObjectKey.split("/").map(encodeURIComponent).join("/");
    await client.send(new commands.CopyObjectCommand({
      Bucket:bucket,Key:destinationObjectKey,CopySource:copySource,
      ...(serverSideEncryption?{ServerSideEncryption:serverSideEncryption}:{}),MetadataDirective:"COPY"
    }));
    const destination=await client.send(new commands.HeadObjectCommand({Bucket:bucket,Key:destinationObjectKey}));
    verifyDestination(destination);
    const destinationDigest=await hashPrivateObject(destinationObjectKey,"documents");
    if(destinationDigest.contentLength!==source.contentLength||destinationDigest.sha256Hex!==expectedSha256Hex||destinationDigest.detectedContentType!==source.contentType)
      throw storageError("STORAGE_PROMOTION_VERIFICATION_FAILED");
    // Keep the quarantine source until the caller has committed upload_status=available.
    // If the database transaction fails, the operation can be retried without data loss.
    return Object.freeze({objectKey:destinationObjectKey,sourceObjectKey,contentLength:destination.ContentLength,sourceRetained:true});
  }
  async function createPrivateDownloadUrl({objectKey,authorized,scanStatus,reviewStatus,expiresInSeconds}={}) {
    if(authorized!==true) throw storageError("STORAGE_DOWNLOAD_FORBIDDEN");
    if(!validObjectKey(objectKey,"documents")) throw storageError("STORAGE_OBJECT_KEY_INVALID");
    if(!["clean","not_scanned"].includes(scanStatus)||reviewStatus!=="approved") throw storageError("STORAGE_DOCUMENT_NOT_RELEASED");
    const ttl=validateTtl(expiresInSeconds,60), command=new commands.GetObjectCommand({Bucket:bucket,Key:objectKey,ResponseContentDisposition:"attachment"});
    const url=await presignGetObject(client,command,{expiresIn:ttl});
    if(typeof url!=="string"||!url.startsWith("https://")) throw storageError("STORAGE_PRESIGN_FAILED");
    return Object.freeze({downloadUrl:url,expiresAt:new Date(clock().getTime()+ttl*1000).toISOString()});
  }
  async function deleteObject({objectKey,privileged}={}) {
    if(privileged!==true) throw storageError("STORAGE_DELETE_FORBIDDEN");
    if(!validObjectKey(objectKey,"quarantine")) throw storageError("STORAGE_DELETE_SCOPE_FORBIDDEN");
    await client.send(new commands.DeleteObjectCommand({Bucket:bucket,Key:objectKey}));
    return Object.freeze({deleted:true});
  }
  async function deleteOrphanedPublishedObject({objectKey,privileged}={}) {
    if(privileged!==true) throw storageError("STORAGE_DELETE_FORBIDDEN");
    if(!validObjectKey(objectKey,"documents")) throw storageError("STORAGE_DELETE_SCOPE_FORBIDDEN");
    await client.send(new commands.DeleteObjectCommand({Bucket:bucket,Key:objectKey}));
    return Object.freeze({deleted:true});
  }
  return Object.freeze({enabled:true,createQuarantineUpload,inspectQuarantineObject,readQuarantineObject,hashQuarantineObject,promoteQuarantinedObject,createPrivateDownloadUrl,deleteObject,deleteOrphanedPublishedObject});
}