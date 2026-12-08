package com.nirvana.internalauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@SpringBootTest(
        classes = {InternalAuthFilterTest.TestApp.class, InternalAuthFilterTest.SampleController.class,
                InternalAuthFilterTest.OperatorController.class, InternalAuthFilterTest.InheritedOperatorController.class,
                InternalAuthFilterTest.SampleExceptionHandler.class},
        properties = "INTERNAL_TOKEN_SECRET=" + InternalAuthFilterTest.SECRET)
@AutoConfigureMockMvc
class InternalAuthFilterTest {

    static final String SECRET = "test-internal-secret-0123456789-abcdef";
    static final String USER = "11111111-1111-1111-1111-111111111111";
    static final String OTHER = "22222222-2222-2222-2222-222222222222";
    static final String SESSION = "33333333-3333-3333-3333-333333333333";

    @Autowired
    MockMvc mvc;

    // ---- 비로그인 요청 (게이트웨이가 헤더를 하나도 안 붙임)

    @Test
    void passesAnonymousRequestToPublicApiWithoutAccount() throws Exception {
        mvc.perform(get("/api/v1/public"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.account").value("anonymous"));
    }

    @Test
    void rejectsAnonymousRequestToLoginRequiredApi() throws Exception {
        mvc.perform(get("/api/v1/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("UNAUTHORIZED"));
    }

    // ---- 로그인 요청

    @Test
    void providesAccountFromGatewayHeaders() throws Exception {
        mvc.perform(fromGateway(get("/api/v1/me"), USER, "USER"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accountId").value(USER))
                .andExpect(jsonPath("$.accountType").value("USER"));
    }

    @Test
    void providesAccountToPublicApiWhenLoggedIn() throws Exception {
        mvc.perform(fromGateway(get("/api/v1/public"), USER, "USER"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.account").value(USER));
    }

    @Test
    void acceptsUppercaseUuid() throws Exception {
        mvc.perform(fromGateway(get("/api/v1/me"), USER.toUpperCase(), "USER"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accountId").value(USER));
    }

    @Test
    void treatsSecretWithoutIdentityAsAnonymous() throws Exception {
        mvc.perform(get("/api/v1/public").header("X-Internal-Token", SECRET))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.account").value("anonymous"));
    }

    // ---- X-Session-Id (선택): auth 비밀번호 변경만 쓰고, 형식이 틀려도 인증은 통과

    @Test
    void providesSessionIdWhenGatewaySendsIt() throws Exception {
        mvc.perform(fromGateway(get("/api/v1/me"), USER, "USER").header("X-Session-Id", SESSION))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sessionId").value(SESSION));
    }

    @Test
    void leavesSessionIdNullWhenMissingOrMalformed() throws Exception {
        mvc.perform(fromGateway(get("/api/v1/me"), USER, "USER"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sessionId").doesNotExist());
        for (String bad : new String[] {"not-a-uuid", "1-1-1-1-1", ""}) {
            mvc.perform(fromGateway(get("/api/v1/me"), USER, "USER").header("X-Session-Id", bad))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.accountId").value(USER))
                    .andExpect(jsonPath("$.sessionId").doesNotExist());
        }
    }

    @Test
    void ignoresSessionIdOnAnonymousRequest() throws Exception {
        mvc.perform(get("/api/v1/public").header("X-Session-Id", SESSION))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.account").value("anonymous"));
    }

    // ---- @LoginAccount를 빠뜨린 파라미터: 쿼리 파라미터로 요청자를 만들지 않는다

    @Test
    void ignoresQueryParametersWhenAnnotationIsMissing() throws Exception {
        mvc.perform(get("/api/v1/no-annotation").param("accountId", USER).param("accountType", "ADMIN"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("UNAUTHORIZED"));
        mvc.perform(fromGateway(get("/api/v1/no-annotation"), USER, "USER")
                        .param("accountId", OTHER).param("accountType", "ADMIN"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accountId").value(USER))
                .andExpect(jsonPath("$.accountType").value("USER"));
    }

    // ---- 게이트웨이를 거치지 않은 요청

    @Test
    void rejectsIdentityHeadersWithoutSecret() throws Exception {
        mvc.perform(get("/api/v1/me").header("X-User-Id", USER).header("X-Account-Type", "ADMIN"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("INVALID_INTERNAL_TOKEN"));
    }

    @Test
    void rejectsWrongSecret() throws Exception {
        mvc.perform(get("/api/v1/public").header("X-Internal-Token", "wrong")
                        .header("X-User-Id", USER).header("X-Account-Type", "USER"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("INVALID_INTERNAL_TOKEN"));
    }

    @Test
    void rejectsMalformedIdentityHeaders() throws Exception {
        String[][] badHeaders = {
                {"not-a-uuid", "USER"},
                {"1-1-1-1-1", "USER"},
                {USER, "SUPERUSER"},
                {USER, "user"}};
        for (String[] bad : badHeaders) {
            mvc.perform(fromGateway(get("/api/v1/me"), bad[0], bad[1]))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.error.code").value("INVALID_INTERNAL_TOKEN"));
        }
    }

    @Test
    void rejectsPartialIdentityHeaders() throws Exception {
        mvc.perform(get("/api/v1/me").header("X-Internal-Token", SECRET).header("X-User-Id", USER))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("INVALID_INTERNAL_TOKEN"));
    }

    // ---- 계정 유형 (@RequireAccountType)

    @Test
    void forbidsUserOnOperatorApi() throws Exception {
        mvc.perform(fromGateway(get("/api/v1/temple-staff"), USER, "USER"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("FORBIDDEN"));
    }

    @Test
    void allowsOperatorOnOperatorApi() throws Exception {
        mvc.perform(fromGateway(get("/api/v1/temple-staff"), USER, "OPERATOR"))
                .andExpect(status().isOk());
    }

    @Test
    void rejectsAnonymousRequestToOperatorApi() throws Exception {
        mvc.perform(get("/api/v1/temple-staff"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("UNAUTHORIZED"));
    }

    @Test
    void allowsAnonymousRequestWhenMethodOverridesProtectedClass() throws Exception {
        mvc.perform(get("/api/v1/temple-staff/public"))
                .andExpect(status().isOk());
    }

    @Test
    void prefersMethodAccountTypeOverClass() throws Exception {
        mvc.perform(fromGateway(get("/api/v1/temple-staff/report"), USER, "ADMIN"))
                .andExpect(status().isOk());
        mvc.perform(fromGateway(get("/api/v1/temple-staff"), USER, "ADMIN"))
                .andExpect(status().isForbidden());
    }

    @Test
    void findsAccountTypeOnParentClass() throws Exception {
        mvc.perform(fromGateway(get("/api/v1/inherited"), USER, "USER"))
                .andExpect(status().isForbidden());
        mvc.perform(fromGateway(get("/api/v1/inherited"), USER, "OPERATOR"))
                .andExpect(status().isOk());
    }

    // ---- 서비스 간 호출 (/internal/**)

    // 결정 34: 서비스 간 호출은 인증하지 않는다. 헤더 없이 와도 통과하고 계정은 만들지 않는다
    @Test
    void acceptsInternalCallWithoutHeaders() throws Exception {
        for (String path : new String[]{"/internal", "/internal/profiles/x"}) {
            mvc.perform(get(path))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.account").value("anonymous"));
        }
    }

    @Test
    void acceptsPublicInternalApiWithoutHeaders() throws Exception {
        mvc.perform(get("/internal/public"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ok").value("true"));
    }

    // 헤더를 보냈다면 다른 경로와 같이 검사한다
    @Test
    void rejectsWrongInternalToken() throws Exception {
        mvc.perform(get("/internal/profiles/x").header("X-Internal-Token", "wrong"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("INVALID_INTERNAL_TOKEN"));
    }

    @Test
    void stillRequiresAccountForExplicitlyProtectedInternalApi() throws Exception {
        mvc.perform(get("/internal/operator"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("UNAUTHORIZED"));
        mvc.perform(fromGateway(get("/internal/operator"), USER, "USER"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("FORBIDDEN"));
        mvc.perform(fromGateway(get("/internal/operator"), USER, "OPERATOR"))
                .andExpect(status().isOk());
    }

    @Test
    void doesNotTreatSimilarPublicPathAsInternal() throws Exception {
        mvc.perform(get("/internalX"))
                .andExpect(status().isOk());
    }

    @Test
    void rejectsForgedIdentityOnInternalApi() throws Exception {
        mvc.perform(get("/internal/profiles/x").header("X-User-Id", USER).header("X-Account-Type", "ADMIN"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("INVALID_INTERNAL_TOKEN"));
    }

    // ---- 검사하지 않는 경로

    @Test
    void skipsHealthCheckAndOpenApiDocs() throws Exception {
        mvc.perform(get("/actuator/health").header("X-Internal-Token", "wrong")).andExpect(status().isOk());
        mvc.perform(get("/v3/api-docs").header("X-User-Id", USER)).andExpect(status().isOk());
    }

    @Test
    void checksPrefixAsWholePathSegment() throws Exception {
        mvc.perform(get("/actuatorX").header("X-User-Id", USER).header("X-Account-Type", "ADMIN"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("INVALID_INTERNAL_TOKEN"));
    }

    @Test
    void refusesShortSecretWithoutPrintingIt() {
        assertThatThrownBy(() -> new InternalAuthFilter("short-secret", null))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageNotContaining("short-secret");
        assertThatThrownBy(() -> new InternalAuthFilter("", null))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new InternalAuthFilter(" ".repeat(40), null))
                .isInstanceOf(IllegalStateException.class);
    }

    // ---- 서비스 Advice에 InternalAuthException 핸들러가 없을 때

    @Test
    void fallsBackTo401WhenNoHandlerResolvesException() throws Exception {
        var filter = new InternalAuthFilter(SECRET, (request, response, handler, exception) -> null);
        var request = new MockHttpServletRequest("GET", "/api/v1/me");
        request.addHeader("X-User-Id", USER);
        request.addHeader("X-Account-Type", "ADMIN");
        var response = new MockHttpServletResponse();
        var chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(chain.getRequest()).isNull();
    }

    // ---- 검사 제외 경로 설정 (nirvana.internal-auth.skipped-path-prefixes)

    @Test
    void usesConfiguredSkippedPrefixesInsteadOfDefaults() throws Exception {
        var filter = new InternalAuthFilter(SECRET, List.of("/docs"), (request, response, handler, exception) -> null);

        var docs = forgedRequest("/docs/openapi.json");
        var docsChain = new MockFilterChain();
        filter.doFilter(docs, new MockHttpServletResponse(), docsChain);
        assertThat(docsChain.getRequest()).isNotNull();

        var actuator = forgedRequest("/actuator/health");
        var actuatorResponse = new MockHttpServletResponse();
        filter.doFilter(actuator, actuatorResponse, new MockFilterChain());
        assertThat(actuatorResponse.getStatus()).isEqualTo(401);
    }

    @Test
    void refusesSkippedPrefixesThatWouldSkipEverything() {
        for (String bad : new String[] {"/", "", "actuator", "/actuator/", "/actuator/**"}) {
            assertThatThrownBy(() -> new InternalAuthFilter(SECRET, List.of(bad), null))
                    .isInstanceOf(IllegalStateException.class);
        }
    }

    @Test
    void bindsSkippedPrefixesWithDefaults() {
        assertThat(bindProperties(Map.of()).skippedPathPrefixes())
                .isEqualTo(InternalAuthFilter.DEFAULT_SKIPPED_PREFIXES);
        assertThat(bindProperties(Map.of("nirvana.internal-auth.skipped-path-prefixes", "/actuator,/docs"))
                .skippedPathPrefixes()).containsExactly("/actuator", "/docs");
    }

    private static InternalAuthProperties bindProperties(Map<String, String> values) {
        return new Binder(new MapConfigurationPropertySource(values))
                .bindOrCreate("nirvana.internal-auth", InternalAuthProperties.class);
    }

    private static MockHttpServletRequest forgedRequest(String uri) {
        var request = new MockHttpServletRequest("GET", uri);
        request.addHeader("X-User-Id", USER);
        request.addHeader("X-Account-Type", "ADMIN");
        return request;
    }

    private static MockHttpServletRequestBuilder fromGateway(MockHttpServletRequestBuilder request,
            String userId, String accountType) {
        return request.header("X-Internal-Token", SECRET)
                .header("X-User-Id", userId)
                .header("X-Account-Type", accountType);
    }

    // ---- 테스트용 앱: 서비스의 컨트롤러와 @RestControllerAdvice 흉내

    @SpringBootApplication
    static class TestApp {
    }

    @RestController
    static class SampleController {

        @PublicAccess
        @GetMapping("/api/v1/public")
        Map<String, String> publicApi(@LoginAccount(required = false) CurrentAccount account) {
            return Map.of("account", account == null ? "anonymous" : account.accountId().toString());
        }

        @RequireAccountType({AccountType.USER, AccountType.OPERATOR, AccountType.ADMIN})
        @GetMapping("/api/v1/me")
        CurrentAccount me(@LoginAccount CurrentAccount account) {
            return account;
        }

        @RequireAccountType({AccountType.USER, AccountType.OPERATOR, AccountType.ADMIN})
        @GetMapping("/api/v1/no-annotation")
        CurrentAccount noAnnotation(CurrentAccount account) {
            return account;
        }

        @GetMapping({"/internal", "/internal/profiles/x"})
        Map<String, String> internal(@LoginAccount(required = false) CurrentAccount account) {
            return Map.of("account", account == null ? "anonymous" : account.accountId().toString());
        }

        @RequireAccountType(AccountType.OPERATOR)
        @GetMapping("/internal/operator")
        Map<String, String> internalOperator() {
            return Map.of("ok", "true");
        }

        @PublicAccess
        @GetMapping("/internal/public")
        Map<String, String> internalPublic() {
            return Map.of("ok", "true");
        }

        @PublicAccess
        @GetMapping({"/actuator/health", "/v3/api-docs", "/actuatorX", "/internalX"})
        Map<String, String> skipped() {
            return Map.of("ok", "true");
        }
    }

    @RestController
    @RequireAccountType(AccountType.OPERATOR)
    static class OperatorController {

        @GetMapping("/api/v1/temple-staff")
        Map<String, String> list() {
            return Map.of("ok", "true");
        }

        @PublicAccess
        @GetMapping("/api/v1/temple-staff/public")
        Map<String, String> publicApi() {
            return Map.of("ok", "true");
        }

        @GetMapping("/api/v1/temple-staff/report")
        @RequireAccountType({AccountType.OPERATOR, AccountType.ADMIN})
        Map<String, String> report() {
            return Map.of("ok", "true");
        }
    }

    @RequireAccountType(AccountType.OPERATOR)
    abstract static class OperatorOnlyController {
    }

    @RestController
    static class InheritedOperatorController extends OperatorOnlyController {

        @GetMapping("/api/v1/inherited")
        Map<String, String> inherited() {
            return Map.of("ok", "true");
        }
    }

    @RestControllerAdvice
    static class SampleExceptionHandler {

        @ExceptionHandler(InternalAuthException.class)
        ResponseEntity<Map<String, Object>> internalAuth(InternalAuthException exception) {
            int status = exception.reason() == InternalAuthException.Reason.FORBIDDEN ? 403 : 401;
            return ResponseEntity.status(status).body(Map.of(
                    "success", false,
                    "error", Map.of("code", exception.reason().name())));
        }
    }
}
