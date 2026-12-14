import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties().apply {
    if (keystorePropsFile.exists()) {
        keystorePropsFile.inputStream().use { load(it) }
    }
}
val localKeystorePath: String? = keystoreProps.getProperty("storeFile")
    ?: "${System.getProperty("user.home")}/.android/cyshield-local.jks".takeIf { file(it).exists() }
val localStorePw: String? = keystoreProps.getProperty("storePassword") ?: System.getenv("CYSHIELD_STORE_PW")
val localKeyAlias: String = keystoreProps.getProperty("keyAlias") ?: "cyshield"
val localKeyPw: String? = keystoreProps.getProperty("keyPassword") ?: System.getenv("CYSHIELD_KEY_PW")
val hasReleaseSigning = localKeystorePath != null && file(localKeystorePath).exists() &&
    !localStorePw.isNullOrBlank() && !localKeyPw.isNullOrBlank()

android {
    namespace = "com.cishya.cyshield"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.cishya.cyshield"
        minSdk = 26
        targetSdk = 35
        versionCode = 2
        versionName = "1.0.1"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    flavorDimensions += "guardMode"
    productFlavors {
        create("sideload") {
            dimension = "guardMode"
            isDefault = true
        }
        create("fullGuard") {
            dimension = "guardMode"
            applicationIdSuffix = ".full"
        }
    }

    signingConfigs {
        create("localRelease") {
            if (hasReleaseSigning) {
                storeFile = file(localKeystorePath!!)
                storePassword = localStorePw
                keyAlias = localKeyAlias
                keyPassword = localKeyPw
                enableV1Signing = true
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("localRelease")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            applicationIdSuffix = ".debug"
            isDebuggable = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.core.splashscreen)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)
    implementation(libs.androidx.navigation.compose)
    implementation(libs.androidx.datastore.preferences)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.google.material)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
    androidTestImplementation(libs.androidx.junit)
    debugImplementation(libs.androidx.compose.ui.tooling)
}
