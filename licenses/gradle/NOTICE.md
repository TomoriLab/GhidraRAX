# Gradle Wrapper

The build uses the Gradle 9.8.0 Wrapper. The original Apache-2.0 header in
`extension/gradlew` and the [license](LICENSE) embedded as `META-INF/LICENSE`
in `extension/gradle/wrapper/gradle-wrapper.jar` are preserved. The separate
[NOTICE](NOTICE) is from the pinned Gradle distribution. The complete
distribution and its auxiliary tools are not included in this repository.

The Wrapper is used to build the Java extension. It is excluded from the
extension ZIP and the standalone Rust worker source ZIP.

- [Gradle Wrapper documentation](https://docs.gradle.org/current/userguide/gradle_wrapper.html)
- [Gradle 9.8.0 binary distribution](https://services.gradle.org/distributions/gradle-9.8.0-bin.zip)
