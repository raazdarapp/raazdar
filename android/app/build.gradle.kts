plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "net.ghostchat.app"
    compileSdk = 36

    defaultConfig {
        applicationId = "app.raazdar"
        minSdk = 26
        targetSdk = 36
        versionCode = (System.getenv("GITHUB_RUN_NUMBER") ?: "62").toInt() + 100
        versionName = "7.14.0"
        // Play Store build (the .aab): hides the "Buy" link, because store rules require their own billing
        buildConfigField("boolean", "STORE", (project.findProperty("storeBuild") ?: "false").toString())
    }
    buildFeatures { buildConfig = true }

    // Sign with your own key if provided (needed so future updates install over this one).
    // Without it, the release APK is signed with a throwaway debug key: fine for testing.
    val ks = System.getenv("GC_KEYSTORE")
    signingConfigs {
        if (ks != null) create("own") {
            storeFile = file(ks)
            storePassword = System.getenv("GC_KEYSTORE_PASS")
            keyAlias = System.getenv("GC_KEY_ALIAS")
            keyPassword = System.getenv("GC_KEY_PASS")
        }
    }
    // Play Store build: leave out the "delete apps" permission (Play restricts it); see src/store/
    if ((project.findProperty("storeBuild") ?: "false").toString() == "true")
        sourceSets.getByName("release").manifest.srcFile("src/store/AndroidManifest.xml")
    buildTypes {
        release {
            isMinifyEnabled = false
            isDebuggable = false
            signingConfig = signingConfigs.getByName(if (ks != null) "own" else "debug")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    lint { abortOnError = false; checkReleaseBuilds = false }
}

dependencies {
    implementation("androidx.webkit:webkit:1.11.0")
    // "Hide my IP": Tor built into the app (Guardian Project, the same Tor used by Orbot)
    implementation("info.guardianproject:tor-android:0.4.8.17.2")
    implementation("info.guardianproject:jtorctl:0.4.5.7")
    implementation("androidx.localbroadcastmanager:localbroadcastmanager:1.1.0")
}

// Bundle the web app INSIDE the APK, so the app's code is never downloaded from the server.
val copyWeb by tasks.registering(Copy::class) {
    from(rootProject.file("../public"))
    into(layout.projectDirectory.dir("src/main/assets/www"))
    exclude("sw.js")
}
tasks.named("preBuild") { dependsOn(copyWeb) }
