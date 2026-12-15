package org.ntqqrev.yogurt.util

import kotlinx.io.files.Path
import kotlinx.io.files.SystemTemporaryDirectory
import java.nio.file.Files

actual fun createTempFile(kind: String, ext: String): Path = Path(
    Files.createTempFile(
        java.nio.file.Path.of(SystemTemporaryDirectory.toString()),
        "yogurt-$kind-",
        ".$ext",
    ).toString(),
)