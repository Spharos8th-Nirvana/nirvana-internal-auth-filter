# 서비스 공통 내부 인증 필터

게이트웨이 뒤에 있는 각 서비스(Spring Boot 4.1, Spring MVC)가 의존성으로 받아 쓰는 라이브러리다.
게이트웨이가 보낸 신원 헤더를 **필터 한 곳에서** 확인하고, 컨트롤러는 "현재 요청자"만 받아 쓴다.
컨트롤러마다 헤더를 파싱하거나 시크릿을 비교하지 않는다.

```
프론트 → 게이트웨이 ─(X-User-Id, X-Account-Type, X-Internal-Token)→ [InternalAuthFilter] → 컨트롤러
         토큰 검증, 로그인 여부,                                      시크릿 확인,              @LoginAccount로 요청자 받음
         ADMIN 경로, 차단 계정                                         요청자 저장               @RequireAccountType로 유형 제한
```

## 무엇을 막나

| 받은 헤더 | 결과 |
|---|---|
| 세 헤더 모두 없음 (비로그인) | 공개 정책은 통과. 보호·미선언 정책은 401 `UNAUTHORIZED` |
| 시크릿 맞음 + `X-User-Id`·`X-Account-Type` | 통과. 요청자 저장 |
| 위 경우에 `X-Session-Id`(JWT `sid`)도 있음 | 통과. `account.sessionId()`에 저장. 없거나 형식이 틀리면 `null`이고 막지 않는다 |
| `/internal`, `/internal/**` (서비스 간 호출) | 인증하지 않는다(결정 34). 헤더 없이 통과하고 정책 미선언 핸들러도 통과. `@PublicAccess`·`@RequireAccountType`을 선언했으면 그 정책을 따른다 |
| 시크릿 없음·다름, 신원 헤더 형식 틀림, 둘 중 하나만 있음 | 401 `INVALID_INTERNAL_TOKEN` (게이트웨이를 거치지 않은 요청) |
| `@RequireAccountType`과 계정 유형이 다름 | 403 `FORBIDDEN` |
| Actuator·OpenAPI·Swagger·기본 오류 처리 | 프레임워크 핸들러는 MVC 정책 검사에서 제외. 같은 경로의 업무 컨트롤러도 정책 선언 필요 |

- 게이트웨이는 비로그인 요청에 시크릿을 **붙이지 않는다**(결정 34). 그래서 공개 조회는 헤더 없이 온다.
- 게이트웨이 Swagger가 각 서비스의 `/v3/api-docs`를 시크릿 없이 가져간다. 그래서 검사하지 않는다.
- "이 사찰의 OWNER인가", "내 예약인가"처럼 DB를 봐야 하는 확인은 이 필터가 하지 않는다. 서비스 로직에서 `account.accountId()`로 확인한다.
- **서비스 포트는 외부에 열지 않는다.** 게이트웨이는 `/internal/**`을 라우팅하지 않으므로 내부 경로는 외부에서 닿지 않는다. 그래서 서비스 간 호출은 인증하지 않는다(결정 34). PG 웹훅의 PG 인증은 서비스에서 검증한다.

## 적용 방법

### 1. 의존성 추가

GitHub Packages(Maven 저장소)에서 받는다. 서비스 `build.gradle`에 추가한다.

```groovy
repositories {
    mavenCentral()
    maven {
        url = uri('https://maven.pkg.github.com/spharos8th-nirvana/nirvana-internal-auth-filter')
        credentials {
            username = providers.environmentVariable('GITHUB_ACTOR').getOrNull()
            password = providers.environmentVariable('GITHUB_TOKEN').getOrNull()
        }
        content {
            includeModule('com.nirvana', 'nirvana-internal-auth-filter')
        }
    }
}

dependencies {
    implementation 'com.nirvana:nirvana-internal-auth-filter:0.1.1'
}
```

- 받는 쪽 토큰에는 `read:packages` 권한이 필요하다. 로컬은 개인 토큰(classic PAT)을 환경변수로 넣고,
  GitHub Actions는 워크플로에 `permissions: packages: read`를 주고 이 패키지의 접근 설정에 서비스 저장소를 추가한다.
  Docker 이미지 안에서 Gradle을 돌리면 빌드 단계에도 같은 값을 넘긴다(이미지에 남지 않게 build secret으로).
- 라이브러리는 Spring Boot·Spring MVC를 포함하지 않는다. 서비스의 `spring-boot-starter-webmvc`를 그대로 쓴다.
- **설정 클래스를 따로 등록하지 않는다.** 서블릿 앱이면 자동 설정으로 켜진다. 기존에 복사해 둔 파일(`InternalAuthConfiguration` 등)이
  있으면 지운다. 남겨 두면 같은 이름의 빈이 겹쳐 기동이 실패하거나, 이름을 바꿨다면 필터·인터셉터가 두 번 등록된다.

| 클래스 (`com.nirvana.internalauth`) | 역할 |
|---|---|
| `CurrentAccount` | 현재 요청자 (`accountId`, `accountType`, `sessionId`). `sessionId`는 auth 비밀번호 변경만 쓰고 다른 서비스는 무시해도 된다 |
| `AccountType` | `USER`, `OPERATOR`, `ADMIN` |
| `LoginAccount` | 컨트롤러 파라미터용 애너테이션 |
| `RequireAccountType` | 계정 유형 제한 애너테이션 |
| `PublicAccess` | 공개 API 선언 애너테이션 |
| `InternalAuthException` | 실패 사유 (`INVALID_INTERNAL_TOKEN`, `UNAUTHORIZED`, `FORBIDDEN`) |
| `InternalAuthFilter` | 헤더 확인 필터. 헤더 이름 상수(`InternalAuthFilter.INTERNAL_TOKEN` 등)도 여기 있다 |
| `InternalAuthConfiguration` | 자동 설정. 필터·파라미터·접근 정책 검사 등록 |

### 2. 오류 응답 연결

서비스의 `@RestControllerAdvice`에 핸들러 하나를 추가한다. 실패 사유를 서비스 자기 `ErrorCode`로 바꾼다.

```java
@ExceptionHandler(InternalAuthException.class)
ResponseEntity<ApiResponse<Void>> internalAuthError(InternalAuthException exception) {
    ErrorCode code = switch (exception.reason()) {
        case INVALID_INTERNAL_TOKEN -> ErrorCode.INVALID_INTERNAL_TOKEN;  // 401
        case UNAUTHORIZED -> ErrorCode.UNAUTHORIZED;                      // 401 (서비스에 따라 AUTHENTICATION_REQUIRED 등)
        case FORBIDDEN -> ErrorCode.FORBIDDEN;                            // 403
    };
    return respond(code);   // 서비스에 있는 공통 응답 메서드
}
```

필터에서 막힌 요청도 이 핸들러를 거쳐 서비스 공통 오류 형식으로 나간다.

> **반드시 추가한다.** Advice에 `@ExceptionHandler(Exception.class)` 같은 catch-all이 있으면, 이 핸들러가 없을 때
> `InternalAuthException`이 catch-all로 들어가 401·403 대신 **500**으로 나간다. 프론트가 재로그인·토큰 재발급을 하지 못한다.
> 적용 후 서비스 테스트에서 `INVALID_INTERNAL_TOKEN`·`UNAUTHORIZED`가 401, `FORBIDDEN`이 403으로 나가는지 확인한다.

### 3. 환경변수

```
INTERNAL_TOKEN_SECRET=<게이트웨이와 같은 값, 32자 이상>
```

없거나 32자 미만이면 서비스가 기동하지 않는다. 오류 메시지에 값은 출력하지 않는다.

- 로컬: `.env`에 넣는다(커밋 금지). `.env.example`에는 이름과 가짜 값만 추가한다. 예: `INTERNAL_TOKEN_SECRET=change-me-to-32-or-more-characters`
- 서버: 배포 env 파일 또는 Secret 저장소로 넣는다. config-repo에 올리지 않는다.
- 테스트: `@SpringBootTest(properties = "INTERNAL_TOKEN_SECRET=...")`처럼 가짜 값을 넣는다. **`@SpringBootTest`가 여러 개면 모두** 넣어야 한다(하나라도 빠지면 그 테스트 컨텍스트가 뜨지 않는다). 기존 설정 이름(`auth.internal-token.secret`, `member.access.internal-token-secret` 등)은 라이브러리가 읽지 않는다.

필터가 헤더를 보지 않는 경로는 기본값이 `/actuator`, `/v3/api-docs`, `/swagger-ui`다.
springdoc 경로를 바꾼 서비스만 `application.yml`에서 덮어쓴다. 기본값에 더하는 게 아니라 **목록 전체를 바꾸므로** 필요한 경로를 모두 적는다.

```yaml
nirvana:
  internal-auth:
    skipped-path-prefixes: /actuator, /docs, /swagger-ui
```

`/`로 시작하지 않거나, `/`로 끝나거나, `*`가 들어간 값은 기동을 막는다(`/`만 넣으면 모든 요청이 검사 없이 지나가기 때문이다).

### 내부 API 호출

서비스 간 `/internal/**` 호출은 인증하지 않는다(결정 34). 인증은 게이트웨이 → 서비스 구간에만 있고,
게이트웨이는 internal 경로를 라우팅하지 않아 외부에서 닿지 않는다.

- 호출 서비스는 `X-Internal-Token`, `X-User-Id`, `X-Account-Type`을 **붙이지 않는다.** 헤더가 없으면 필터는 그대로 통과시키고
  `CurrentAccount`도 만들지 않는다. 헤더를 붙이면 다른 경로와 같이 검사해서, 시크릿이 틀리거나 신원 헤더가 하나만 있으면 401이다.
- 내부 컨트롤러는 정책 애너테이션 없이 둘 수 있다(매핑 경로가 모두 `/internal`, `/internal/**`일 때만). 기동 검사가 막지 않는다.
- 내부 핸들러에 `@PublicAccess`를 선언해도 통과한다. `@RequireAccountType`을 선언하면 일반 API처럼 사용자 신원이 필요하므로
  서비스 간 호출에는 쓰지 않는다.
- `nirvana.internal-auth.skipped-path-prefixes`에 `/internal`을 넣을 필요는 없다.

### 4. 컨트롤러에서 쓰기

일반 업무 API는 클래스 또는 메서드에 `@PublicAccess` 또는 `@RequireAccountType`을 선언한다.
기동에 실패하면 로그의 컨트롤러, 메서드, HTTP Method, URI와 실패 원인을 확인한다.
메서드 정책은 클래스 정책보다 우선하고, 같은 위치의 중복 선언과 빈 계정 유형 배열은 허용하지 않는다.

```java
// 로그인 필요. 비로그인이면 401
@RequireAccountType({AccountType.USER, AccountType.OPERATOR, AccountType.ADMIN})
@GetMapping("/api/v1/profiles/me")
public ApiResponse<ProfileResponse> me(@LoginAccount CurrentAccount account) {
    return ApiResponse.ok(ProfileResponse.from(profiles.findActiveProfile(account.accountId())));
}

// 공개 조회. 로그인했으면 account가 있고, 아니면 null
@PublicAccess
@GetMapping("/api/v1/temples/{templeUuid}")
public ApiResponse<TempleResponse> get(@PathVariable UUID templeUuid,
                                       @LoginAccount(required = false) CurrentAccount account) { ... }

// 운영자 전용. USER·ADMIN은 403, 비로그인은 401. 클래스에 붙이면 모든 메서드에 적용
@RestController
@RequireAccountType(AccountType.OPERATOR)
class TempleStaffController { ... }

// 메서드에 붙이면 클래스 설정보다 우선
@RequireAccountType({AccountType.OPERATOR, AccountType.ADMIN})
@GetMapping("/api/v1/temple-staff/{templeUuid}/report")
public ApiResponse<...> report(...) { ... }
```

### 5. 기존 코드 정리

- 컨트롤러의 `@RequestHeader("X-Internal-Token")`, `@RequestHeader("X-User-Id")`, `@RequestHeader("X-Account-Type")` 파라미터를 지우고 `@LoginAccount CurrentAccount`로 바꾼다.
- 기존 내부 인증 코드(auth `AuthenticatedUser`·`AuthenticatedUserArgumentResolver`·`InternalTokenVerifier`, member `GatewayProfileAccess`)와 그 설정을 지운다.
- "일반 회원만" 같은 제한이 기존 검증 코드 안에 있었다면 컨트롤러에 `@RequireAccountType(AccountType.USER)`로 옮긴다.
- Swagger 문서에 신원 헤더 파라미터가 보였다면 같이 사라진다. 인터페이스의 `CurrentAccount` 파라미터에는 `@Parameter(hidden = true)`를 붙인다. 로그인 필요 API는 `bearerAuth` 보안 스키마로 표시한다.

### 6. 테스트 고치기 (auth·member 시험 적용에서 확인)

- **`MockMvcBuilders.webAppContextSetup(context)`는 서블릿 필터를 붙이지 않는다.** REST Docs 등으로 직접 만든 MockMvc는 필터를 추가해야 한다. 안 하면 정상 요청도 401이다. `@AutoConfigureMockMvc`로 주입받은 MockMvc는 필터가 이미 붙어 있다.

  ```java
  mvc = MockMvcBuilders.webAppContextSetup(context)
          .addFilters(context.getBean("internalAuthFilter", FilterRegistrationBean.class).getFilter())
          ...
  ```

- 오류 코드가 바뀌는 경우가 있다. 기대값을 고친다.

  | 요청 | 기존 auth | 기존 member | 라이브러리 |
  |---|---|---|---|
  | 헤더 없음 → 로그인 필요 API | `INVALID_INTERNAL_TOKEN` | `INVALID_INTERNAL_TOKEN` | `UNAUTHORIZED`(member는 `AUTHENTICATION_REQUIRED`) |
  | 시크릿 맞음 + `X-User-Id` 형식 틀림·하나만 있음 | `UNAUTHORIZED` | `INVALID_INTERNAL_TOKEN` | `INVALID_INTERNAL_TOKEN` |

  헤더가 하나도 없으면 비로그인으로 보기 때문이다(결정 34). 게이트웨이를 거친 요청에서는 둘 다 생기지 않는다.

## 검증

이 저장소에서 `./gradlew build`를 돌리면 접근 정책, 필터 동작, 자동 설정 등록을 확인한다.
서비스에 적용한 뒤에는 `InternalAuthFilterTest.java`를 참고해 서비스 테스트에도 같은 경우를 넣는다.

## 빌드와 발행

- 로컬 빌드: `./gradlew build` (Windows는 `gradlew.bat build`)
- 로컬 Maven에 설치해 서비스에서 먼저 시험: `./gradlew publishToMavenLocal` 후 서비스 `repositories`에 `mavenLocal()` 추가
- GitHub Packages 발행은 Actions(`.github/workflows/publish.yml`)가 한다. `main`에서 `build.gradle`의 버전과 같은 태그를 푸시한다.

  ```bash
  git switch main && git pull
  git tag v0.1.0 && git push origin v0.1.0
  ```

  태그가 `main`에 없는 커밋을 가리키거나 버전과 다르면 워크플로가 발행 전에 실패한다.
  로컬에서 직접 발행하려면 `GITHUB_ACTOR`, `GITHUB_TOKEN`(`write:packages`)을 넣고 `./gradlew publish`를 쓴다(비상용).
- 같은 버전은 다시 발행할 수 없다. 바꾼 내용을 내보낼 때마다 `build.gradle`의 `version`을 올린다.
  서비스 동작이 바뀌는 변경(막는 요청이 늘어나는 등)은 마이너 이상을 올리고 이 README에 적는다.
