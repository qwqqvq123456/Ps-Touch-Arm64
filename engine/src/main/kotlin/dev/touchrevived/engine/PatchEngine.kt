package dev.touchrevived.engine

import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile

class SourceInspection(
    val sha256: String,
    val size: Long,
    val supported: Boolean,
    val missingEntries: List<String>,
    val entryCount: Int,
)

class PatchResult(
    val output: File,
    val sha256: String,
    val size: Long,
    val signerFingerprint: String,
    val entries: Int,
    val steps: List<String>,
)

data class DexPatchVariant(
    val entry: String,
    val delta: ByteArray,
    val inputSha256: String,
    val outputSha256: String,
    val deltaSha256: String,
    val optionId: String,
)

/**
 * Applies a prebuilt bundle to the user supplied source APK. Everything that runs here is a
 * verified byte level transformation: hashes are checked before and after each patch.
 */
class PatchEngine(private val workspace: File) {
    fun readHeader(bundle: File): BundleHeader = BundleCrypto.readHeader(bundle)

    fun inspect(source: File, header: BundleHeader): SourceInspection {
        val sha = sha256(source)
        val missing = mutableListOf<String>()
        var count = 0
        ZipFile(source).use { zip ->
            count = zip.size()
            for (entry in header.source.requiredEntries) if (zip.getEntry(entry) == null) missing += entry
        }
        return SourceInspection(sha, source.length(), sha in header.source.sha256 && missing.isEmpty(), missing, count)
    }

    fun inspect(source: File, manifest: BundleManifest): SourceInspection {
        val sha = sha256(source)
        val missing = mutableListOf<String>()
        var count = 0
        ZipFile(source).use { zip ->
            count = zip.size()
            for (entry in manifest.source.requiredEntries) {
                if (zip.getEntry(entry) == null) missing += entry
            }
        }
        return SourceInspection(
            sha256 = sha,
            size = source.length(),
            supported = sha in manifest.source.sha256 && missing.isEmpty(),
            missingEntries = missing,
            entryCount = count,
        )
    }

    fun patch(
        source: File,
        bundle: File,
        output: File,
        identity: SigningIdentity,
        packageNameOverride: String? = null,
        mods: ModSelection = ModSelection.NONE,
        dexVariant: DexPatchVariant? = null,
        onEvent: (PatchEvent) -> Unit,
    ): PatchResult {
        workspace.mkdirs()
        val steps = mutableListOf<String>()
        var entryCount = 0
        val (manifest, bundleEntries) = classifyFailure(PatchErrorCode.BUNDLE_INVALID) {
            BundleCrypto.decryptEntries(bundle, source)
        }
        val targetPackage = packageNameOverride ?: manifest.packageName
        if (targetPackage != null) {
            ApkPackageRenamer.validatePackageName(targetPackage)
        }
        val resourceOwners = manifest.resourceOverrides.map { it.entry } +
            manifest.resourceTransforms.map { it.entry } + manifest.sourceCopies.map { it.entry }
        check(resourceOwners.size == resourceOwners.toSet().size) {
            "Bundle declares multiple owners for a resource entry"
        }

        fun step(id: String) {
            steps += id
            onEvent(PatchEvent.Step(id, PatchEvent.Step.State.RUNNING))
        }

        fun done(id: String) = onEvent(PatchEvent.Step(id, PatchEvent.Step.State.DONE))

        step("validate")
        val inspection = inspect(source, manifest)
        if (!inspection.supported) {
            if (inspection.missingEntries.isNotEmpty()) {
                throw PatchException(
                    PatchErrorCode.SOURCE_MISSING_ENTRIES,
                    "APK sem os arquivos esperados: ${inspection.missingEntries.joinToString(", ")}",
                )
            }
            throw PatchException(
                PatchErrorCode.SOURCE_UNSUPPORTED,
                "APK não suportado (SHA-256 ${inspection.sha256.take(16)}…)",
            )
        }
        onEvent(PatchEvent.Message(LogCode.SOURCE_VERIFIED, listOf(inspection.sha256)))
        done("validate")

        run {
            step("swf")
            val swfEntry = manifest.source.swfEntry
            val swfRaw = readEntry(source, swfEntry)
            val swfPatched = applySwfOperation(swfRaw, manifest.formatVersion, manifest.swf, bundleEntries)
            val swfOut = SwfTransformations.applyMods(swfPatched, mods)
            val finalSwfSha256 = PatchEngine.sha256(swfOut)
            validateAirLicenseForSwf(finalSwfSha256, manifest)
            val applied = mods.enabled()
            if (applied.isNotEmpty()) {
                onEvent(PatchEvent.Message(LogCode.MODS_APPLIED, applied.map { it.id }))
            }
            onEvent(PatchEvent.Message(LogCode.SWF_OUTPUT, listOf((swfOut.size / 1024).toString())))
            done("swf")

            step("dex")
            val dexOut = mutableMapOf<String, ByteArray>()
            var variantApplied = false
            classifyFailure(PatchErrorCode.DEX_HASH_MISMATCH) {
                for (dex in manifest.dexPatches) {
                    val input = readBundle(bundleEntries, "shell/${dex.entry}")
                    check(sha256(input) == dex.inputSha256) { "DEX ${dex.entry} inesperado no bundle" }
                    val patched = BsPatch.patch(input, readBundle(bundleEntries, dex.patch))
                    check(sha256(patched) == dex.outputSha256) { "DEX ${dex.entry} não confere após o patch" }
                    val option = dexVariant
                    val final = if (option == null) {
                        patched
                    } else {
                        check(option.entry == dex.entry) { "Optional DEX option entry mismatch: ${option.entry}" }
                        check(option.inputSha256 == dex.inputSha256) { "Optional DEX option input hash mismatch" }
                        check(sha256(option.delta) == option.deltaSha256) { "Optional DEX option delta hash mismatch" }
                        val variantPatched = BsPatch.patch(input, option.delta)
                        check(sha256(variantPatched) == option.outputSha256) { "Optional DEX option output hash mismatch" }
                        onEvent(PatchEvent.Message(LogCode.DEX_OPTION, listOf(option.optionId)))
                        variantApplied = true
                        variantPatched
                    }
                    dexOut[dex.entry] = final
                }
                check(dexVariant == null || variantApplied) { "Optional DEX option entry not found in bundle" }
            }
            onEvent(PatchEvent.Message(LogCode.DEX_PATCHED, listOf(dexOut.size.toString())))
            done("dex")

            step("resources")
            val resources = mutableMapOf<String, ByteArray>()
            val excluded = manifest.sourceExcludes.toSet()
            ZipFile(source).use { zip ->
                for (entry in zip.entries()) {
                    if (entry.isDirectory || !entry.name.startsWith("assets/resource/")) continue
                    if (entry.name in excluded) continue
                    resources[entry.name] = zip.getInputStream(entry).use { it.readBytes() }
                }
            }
            for (override in manifest.resourceOverrides) {
                resources[override.entry] = readBundle(bundleEntries, override.bundlePath)
            }
            for (transform in manifest.resourceTransforms) {
                val input = resources[transform.entry]
                    ?: error("Resource transformation source missing: ${transform.entry}")
                resources[transform.entry] = classifyFailure(PatchErrorCode.RESOURCE_MISMATCH) {
                    ResourceTransformations.applyVerified(
                        transform.entry,
                        transform.operation,
                        input,
                        transform.inputSha256,
                        transform.outputSha256,
                    )
                }
            }
            val sourceCopies = classifyFailure(PatchErrorCode.RESOURCE_MISMATCH) {
                readSourceCopies(source, manifest.sourceCopies)
            }
            onEvent(PatchEvent.Message(LogCode.RESOURCES, listOf(resources.size.toString())))
            done("resources")

            step("assemble")
            val unsigned = File(workspace, "unsigned.apk")
            unsigned.delete()
            val entries = linkedMapOf<String, ByteArray>()
            for ((path, data) in bundleEntries) {
                if (!path.startsWith("shell/")) continue
                val name = path.removePrefix("shell/")
                if (isSignatureFile(name)) continue
                entries[name] = dexOut[name] ?: data
            }
            entries.putAll(resources)
            resolveAirLicense(finalSwfSha256, manifest)?.let { license ->
                val data = readBundle(bundleEntries, license.bundlePath)
                check(sha256(data) == license.sha256) { "AIR license inesperada no bundle" }
                entries[license.entry] = data
            }
            for ((entry, data) in sourceCopies) {
                check(entry !in entries) { "Destino de cópia já declarado: $entry" }
                entries[entry] = data
            }
            entries[swfEntry] = swfOut
            for (lib in manifest.nativeLibs) {
                entries[lib.entry] = readBundle(bundleEntries, lib.bundlePath)
            }
            if (targetPackage != null) {
                val rawManifest = entries["AndroidManifest.xml"]
                    ?: error("AndroidManifest.xml missing from assembled APK")
                val (oldPackage, renamedManifest) = ApkPackageRenamer.renameManifest(rawManifest, targetPackage)
                entries["AndroidManifest.xml"] = renamedManifest
                if (oldPackage != targetPackage) {
                    val rawArsc = entries["resources.arsc"]
                        ?: error("resources.arsc missing from assembled APK")
                    entries["resources.arsc"] = ApkPackageRenamer.renameResourcesArsc(rawArsc, oldPackage, targetPackage)
                    onEvent(PatchEvent.Message(LogCode.PACKAGE_RENAMED, listOf(oldPackage, targetPackage)))
                }
            }

            entryCount = entries.size
            classifyFailure(PatchErrorCode.ASSEMBLE_FAILED) { writeApk(unsigned, entries, onEvent) }
            onEvent(
                PatchEvent.Message(
                    LogCode.APK_ASSEMBLED,
                    listOf((unsigned.length() / 1024 / 1024).toString(), entries.size.toString()),
                ),
            )
            done("assemble")

            step("sign")
            output.parentFile?.mkdirs()
            output.delete()
            val certs = classifyFailure(PatchErrorCode.SIGN_FAILED) {
                ApkSigning.sign(unsigned, output, identity)
                assertAlignment(output)
                ApkSigning.verify(output)
            }
            onEvent(PatchEvent.Message(LogCode.SIGNED, listOf(certs.size.toString())))
            done("sign")
        }

        unsignedCleanup()
        return PatchResult(
            output = output,
            sha256 = sha256(output),
            size = output.length(),
            signerFingerprint = identity.sha256Fingerprint,
            entries = entryCount,
            steps = steps,
        )
    }

    private fun assertAlignment(apk: File) {
        java.io.RandomAccessFile(apk, "r").use { raf ->
            val len = raf.length()
            val searchLen = minOf(len, 65557L).toInt()
            val buffer = ByteArray(searchLen)
            raf.seek(len - searchLen)
            raf.readFully(buffer)

            var eocdOffset = -1L
            for (i in searchLen - 22 downTo 0) {
                if (buffer[i] == 0x50.toByte() && buffer[i + 1] == 0x4b.toByte() &&
                    buffer[i + 2] == 0x05.toByte() && buffer[i + 3] == 0x06.toByte()
                ) {
                    eocdOffset = len - searchLen + i
                    break
                }
            }
            check(eocdOffset >= 0) { "EOCD record not found in ${apk.name}" }

            raf.seek(eocdOffset + 12)
            val cdSize = Integer.toUnsignedLong(Integer.reverseBytes(raf.readInt()))
            val cdOffset = Integer.toUnsignedLong(Integer.reverseBytes(raf.readInt()))

            var pos = cdOffset
            val cdEnd = cdOffset + cdSize
            while (pos < cdEnd) {
                raf.seek(pos)
                val sig = Integer.reverseBytes(raf.readInt())
                if (sig != 0x02014b50) break
                raf.seek(pos + 10)
                val method = java.lang.Short.reverseBytes(raf.readShort()).toInt() and 0xFFFF
                raf.seek(pos + 28)
                val nameLen = java.lang.Short.reverseBytes(raf.readShort()).toInt() and 0xFFFF
                val extraLen = java.lang.Short.reverseBytes(raf.readShort()).toInt() and 0xFFFF
                val commentLen = java.lang.Short.reverseBytes(raf.readShort()).toInt() and 0xFFFF
                raf.seek(pos + 42)
                val localOffset = Integer.toUnsignedLong(Integer.reverseBytes(raf.readInt()))
                val nameBytes = ByteArray(nameLen)
                raf.seek(pos + 46)
                raf.readFully(nameBytes)
                val name = String(nameBytes, Charsets.UTF_8)
                pos += 46 + nameLen + extraLen + commentLen

                raf.seek(localOffset + 26)
                val locNameLen = java.lang.Short.reverseBytes(raf.readShort()).toInt() and 0xFFFF
                val locExtraLen = java.lang.Short.reverseBytes(raf.readShort()).toInt() and 0xFFFF
                val dataOffset = localOffset + 30 + locNameLen + locExtraLen

                if (name.endsWith(".so")) {
                    check(dataOffset % 16384L == 0L) {
                        "Native library $name is not 16KB aligned (offset $dataOffset)"
                    }
                } else if (name == "resources.arsc" || method == 0) {
                    check(dataOffset % 4L == 0L) {
                        "Stored entry $name is not 4-byte aligned (offset $dataOffset)"
                    }
                }
            }
        }
    }

    private fun writeApk(file: File, entries: Map<String, ByteArray>, onEvent: (PatchEvent) -> Unit) {
        AlignedZipWriter(file).use { writer ->
            var index = 0
            for ((name, data) in entries) {
                val alignment = when {
                    name.endsWith(".so") -> 16 * 1024
                    name == "resources.arsc" -> 4
                    else -> 4
                }
                val store = name.endsWith(".so") ||
                    name == "resources.arsc" ||
                    name.endsWith(".png") ||
                    name.endsWith(".jpg") ||
                    name.endsWith(".jpeg") ||
                    name.endsWith(".gif") ||
                    name == "res/b8" ||
                    name == "res/iv" ||
                    name == "androidsupportmultidexversion.txt"
                writer.add(name, data, store = store, alignment = alignment)
                index++
                if (index % 25 == 0) onEvent(PatchEvent.Progress(index, entries.size))
            }
            writer.finish()
        }
    }

    private fun readEntry(apk: File, name: String): ByteArray =
        ZipFile(apk).use { zip ->
            val entry = zip.getEntry(name) ?: error("Entrada ausente no APK: $name")
            zip.getInputStream(entry).use { it.readBytes() }
        }

    internal fun readSourceCopies(source: File, copies: List<SourceCopy>): Map<String, ByteArray> {
        val result = copies.associate { copy ->
            val bytes = readEntry(source, copy.sourceEntry)
            check(sha256(bytes) == copy.sha256) {
                "Arquivo de origem inesperado: ${copy.sourceEntry}"
            }
            copy.entry to bytes
        }
        check(result.size == copies.size) { "Destino duplicado em cópias da origem" }
        return result
    }

    private fun readBundle(entries: Map<String, ByteArray>, path: String): ByteArray =
        entries[path] ?: error("Entrada ausente no bundle: $path")

    private fun isSignatureFile(name: String): Boolean {
        if (name == "META-INF/MANIFEST.MF") return true
        if (!name.startsWith("META-INF/")) return false
        return name.endsWith(".SF") || name.endsWith(".RSA") || name.endsWith(".DSA") ||
            name.endsWith(".EC") || name.endsWith(".MF")
    }

    private fun unsignedCleanup() {
        File(workspace, "unsigned.apk").delete()
    }

    companion object {
        fun sha256(file: File): String {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buffer = ByteArray(256 * 1024)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    digest.update(buffer, 0, read)
                }
            }
            return digest.digest().joinToString("") { "%02x".format(it) }
        }

        fun sha256(bytes: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(bytes)
                .joinToString("") { "%02x".format(it) }
    }
}

internal fun resolveAirLicense(finalSwfSha256: String, manifest: BundleManifest): AirLicense? =
    manifest.airLicenses[finalSwfSha256]
        ?: manifest.airLicense?.takeIf { finalSwfSha256 == manifest.swf.resultSha256 }

internal fun validateAirLicenseForSwf(finalSwfSha256: String, manifest: BundleManifest) {
    if (manifest.airLicense == null && manifest.airLicenses.isEmpty()) return
    if (resolveAirLicense(finalSwfSha256, manifest) == null) {
        throw ModsWithoutLicenseException("SWF modificado exige licença AIR própria")
    }
}

/** Bundle entry holding a finished SWF for [SwfPatch.operation] == "replace". */
internal const val SWF_REPLACEMENT_PATH = "swf/replacement.swf"

internal fun applySwfOperation(
    source: ByteArray,
    manifestVersion: Int,
    swf: SwfPatch,
    entries: Map<String, ByteArray>,
): ByteArray {
    if (swf.operation == "replace") {
        // The source APK may already carry a rewritten SWF (repacked / community builds).
        // In that case the bundle ships the finished SWF, so the source bytes are irrelevant.
        require(manifestVersion >= 3) { "Legacy bundle cannot declare a SWF replacement" }
        require(swf.patch == null) { "Replacement bundle cannot include a SWF delta" }
        val prebuilt = entries[SWF_REPLACEMENT_PATH]
            ?: error("Entrada ausente no bundle: $SWF_REPLACEMENT_PATH")
        check(PatchEngine.sha256(prebuilt) == swf.resultSha256) {
            "SWF de substituição inesperado"
        }
        return prebuilt
    }
    check(PatchEngine.sha256(source) == swf.sourceSha256) {
        "SWF de origem não confere com o bundle"
    }
    val output = when (manifestVersion) {
        1, 2 -> {
            require(swf.operation == null) { "Legacy bundle cannot declare a SWF operation" }
            val patchPath = requireNotNull(swf.patch) { "Legacy bundle has no SWF patch" }
            BsPatch.patch(source, entries[patchPath] ?: error("Entrada ausente no bundle: $patchPath"))
        }
        3 -> {
            require(swf.patch == null) { "Transform bundle cannot include a SWF delta" }
            when (swf.operation) {
                "local-transform-v1" -> SwfTransformations.patchStartupSyncBrushAndPaint(source)
                "local-transform-v2" -> SwfTransformations.patchStartupSyncBrushPaintAndResize(source)
                else -> throw IllegalArgumentException("Unsupported SWF operation")
            }
        }
        else -> error("Unsupported bundle manifest version")
    }
    check(PatchEngine.sha256(output) == swf.resultSha256) {
        "SWF patch produziu um arquivo inesperado"
    }
    return output
}
