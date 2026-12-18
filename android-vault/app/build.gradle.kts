plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.zerotrace.vault"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.zerotrace.vault"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "1.0.0-day1"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        // Pre-authorized Slip Rule toggle: sends X-ZeroTrace-Dev-Auth when true
        buildConfigField("boolean", "USE_DEV_AUTH_HEADER", "false")
buildConfigField("String", "API_BASE_URL", "\"https://qgr8maghtj.execute-api.ap-south-1.amazonaws.com\"")
buildConfigField("String", "COGNITO_REGION", "\"ap-south-1\"")
buildConfigField("String", "COGNITO_CLIENT_ID", "\"6n7nmdq66a8s62qfol0pmaf7q5\"")
buildConfigField("String", "WS_URL", "\"wss://dzk34qiod2.execute-api.ap-south-1.amazonaws.com/prod\"")
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            buildConfigField("boolean", "USE_DEV_AUTH_HEADER", "false")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    buildFeatures {
        buildConfig = true
    }

    packaging {
        resources {
            // bcprov and jspecify both ship this OSGi manifest; it is unused on Android.
            excludes += "META-INF/versions/9/OSGI-INF/MANIFEST.MF"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlin {
        compilerOptions {
            jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        }
    }

    testOptions {
        unitTests.all {
            it.testLogging {
                events("passed", "skipped", "failed", "standardOut", "standardError")
                showStandardStreams = true
            }
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.16.0")
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("com.google.android.material:material:1.13.0")
    implementation("androidx.activity:activity-ktx:1.12.3")
    implementation("androidx.constraintlayout:constraintlayout:2.2.1")
    implementation("com.google.code.gson:gson:2.11.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    // RFC 7748 X25519 for KWRAP-v1 (platform XDH is unavailable on minSdk 26)
    implementation("org.bouncycastle:bcprov-jdk18on:1.80")

    testImplementation("junit:junit:4.13.2")
    testImplementation("com.squareup.okhttp3:mockwebserver:4.12.0")
}
