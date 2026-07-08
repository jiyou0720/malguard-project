FROM gradle:8.8-jdk21-alpine AS build
WORKDIR /app

# 의존성만 먼저 복사해 캐시 활용
COPY build.gradle settings.gradle* ./
RUN gradle dependencies --no-daemon || true

COPY src ./src
RUN gradle bootJar --no-daemon -x test

FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
COPY --from=build /app/build/libs/*.jar app.jar
RUN mkdir -p /app/uploads
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
