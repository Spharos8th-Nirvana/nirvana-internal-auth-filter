# 서비스 공통 내부 인증 필터

게이트웨이 뒤에 있는 각 서비스(Spring Boot 4.1, Spring MVC)에 복사해서 쓰는 파일 묶음이다.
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
| `/internal`, `/internal/**` | 유효한 `X-Internal-Token` 필요. 누락·불일치는 401 `INVALID_INTERNAL_TOKEN` |
| 시크릿 없음·다름, 신원 헤더 형식 틀림, 둘 중 하나만 있음 | 401 `INVALID_INTERNAL_TOKEN` (게이트웨이를 거치지 않은 요청) |
| `@RequireAccountType`과 계정 유형이 다름 | 403 `FORBIDDEN` |
| Actuator·OpenAPI·Swagger·기본 오류 처리 | 프레임워크 핸들러는 MVC 정책 검사에서 제외. 같은 경로의 업무 컨트롤러도 정책 선언 필요 |

- 게이트웨이는 비로그인 요청에 시크릿을 **붙이지 않는다**(결정 34). 그래서 공개 조회는 헤더 없이 온다.
- 게이트웨이 Swagger가 각 서비스의 `/v3/api-docs`를 시크릿 없이 가져간다. 그래서 검사하지 않는다.
- "이 사찰의 OWNER인가", "내 예약인가"처럼 DB를 봐야 하는 확인은 이 필터가 하지 않는다. 서비스 로직에서 `account.accountId()`로 확인한다.
- **서비스 포트는 외부에 열지 않는다.** 내부 경로는 공통 시크릿 인증을 사용한다. PG 웹훅의 PG 인증은 서비스에서 검증한다.

## 적용 방법

### 1. 파일 복사

`src/main/java/com/nirvana/example/internalauth/`의 파일 10개를 서비스로 복사하고 패키지 이름을 바꾼다.
예: `com.nirvana.member.auth`

| 파일 | 역할 |
|---|---|
| `InternalAuthFilter.java` | 헤더 확인 필터 |
| `InternalAuthConfiguration.java` | 필터·파라미터·계정 유형 검사 등록 |
| `CurrentAccount.java` | 현재 요청자 (`accountId`, `accountType`, `sessionId`). `sessionId`는 auth 비밀번호 변경만 쓰고 다른 서비스는 무시해도 된다 |
| `AccountType.java` | `USER`, `OPERATOR`, `ADMIN` |
| `LoginAccount.java` | 컨트롤러 파라미터용 애너테이션 |
| `RequireAccountType.java` | 계정 유형 제한 애너테이션 |
| `PublicAccess.java` | 공개 API 선언 애너테이션 |
| `EndpointAccessPolicyResolver.java` | 메서드·클래스 접근 정책 해석 |
| `EndpointAccessPolicyValidator.java` | 기동 시 MVC 접근 정책 검사 |
| `InternalAuthException.java` | 실패 사유 (`INVALID_INTERNAL_TOKEN`, `UNAUTHORIZED`, `FORBIDDEN`) |

의존성 추가는 없다. `spring-boot-starter-webmvc`만 있으면 된다.
들여쓰기는 member·auth와 같은 4칸 공백이다. 서비스 코드가 탭이면 IDE 포맷으로 맞춘다.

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
- 테스트: `@SpringBootTest(properties = "INTERNAL_TOKEN_SECRET=...")`처럼 가짜 값을 넣는다. **`@SpringBootTest`가 여러 개면 모두** 넣어야 한다(하나라도 빠지면 그 테스트 컨텍스트가 뜨지 않는다). 기존 설정 이름(`auth.internal-token.secret`, `member.access.internal-token-secret` 등)은 템플릿이 읽지 않는다.

### 내부 API 호출

호출 서비스는 수신 서비스와 동일한 환경변수 `INTERNAL_TOKEN_SECRET` 값을 읽어
내부 REST 요청의 `X-Internal-Token` 헤더에 넣는다. 예를 들어 RestClient 호출에는
`.header(InternalAuthFilter.INTERNAL_TOKEN, internalTokenSecret)`을 사용한다.
시크릿과 헤더 값은 로그나 저장소에 남기지 않는다.

내부 매핑은 경로에 따라 서비스 인증이 적용된다. 토큰만 전달한 호출에는
`CurrentAccount`가 생성되지 않는다. 내부 핸들러가 `@RequireAccountType`을
선언한 경우에는 검증된 사용자 신원과 해당 계정 유형도 필요하다.

기존 호출자 모두가 헤더를 보내도록 먼저 배포하고, 호출을 확인한 뒤 수신자의
검증을 필수화한다. 공통 시크릿은 호출 서비스의 개별 신원을 확인할 수 없다.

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

  | 요청 | 기존 auth | 기존 member | 템플릿 |
  |---|---|---|---|
  | 헤더 없음 → 로그인 필요 API | `INVALID_INTERNAL_TOKEN` | `INVALID_INTERNAL_TOKEN` | `UNAUTHORIZED`(member는 `AUTHENTICATION_REQUIRED`) |
  | 시크릿 맞음 + `X-User-Id` 형식 틀림·하나만 있음 | `UNAUTHORIZED` | `INVALID_INTERNAL_TOKEN` | `INVALID_INTERNAL_TOKEN` |

  헤더가 하나도 없으면 비로그인으로 보기 때문이다(결정 34). 게이트웨이를 거친 요청에서는 둘 다 생기지 않는다.

## 검증

이 폴더에서 `./gradlew test`를 돌리면 접근 정책과 필터 동작을 확인한다.
서비스에 적용한 뒤에는 `InternalAuthFilterTest.java`를 참고해 서비스 테스트에도 같은 경우를 넣는다.
