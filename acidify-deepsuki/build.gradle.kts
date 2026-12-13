plugins {
    id("buildsrc.convention.kotlin-multiplatform")
    alias(libs.plugins.kotlin.serialization)
}

group = "org.ntqqrev"
version = providers.gradleProperty("acidify.version").get()

kotlin {
    sourceSets {
        commonMain.dependencies {
            api(project(":acidify-core"))
            implementation(libs.kotlinx.serialization.json)
            implementation(libs.bundles.ktor.client)
        }
    }
}
