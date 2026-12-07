package com.nirvana.internalauth;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.http.server.RequestPath;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;
import org.springframework.web.servlet.HandlerExceptionResolver;

public class InternalAuthFilter extends OncePerRequestFilter {

    public static final String USER_ID = "X-User-Id";
    public static final String ACCOUNT_TYPE = "X-Account-Type";
    public static final String INTERNAL_TOKEN = "X-Internal-Token";
    /** JWT sid. 선택 헤더라 익명 판단과 검증에는 쓰지 않는다 */
    public static final String SESSION_ID = "X-Session-Id";

    static final int MIN_SECRET_LENGTH = 32;

    private static final String VERIFIED_INTERNAL_TOKEN = InternalAuthFilter.class.getName() + ".verified";
    private static final PathPattern INTERNAL_PATH = PathPatternParser.defaultInstance.parse("/internal/**");

    // 게이트웨이 Swagger가 /v3/api-docs를 시크릿 없이 가져가고, 헬스체크도 헤더 없이 온다
    static final List<String> DEFAULT_SKIPPED_PREFIXES = List.of("/actuator", "/v3/api-docs", "/swagger-ui");

    private final byte[] secret;
    private final List<String> skippedPrefixes;
    private final HandlerExceptionResolver exceptionResolver;

    public InternalAuthFilter(String secret, HandlerExceptionResolver exceptionResolver) {
        this(secret, DEFAULT_SKIPPED_PREFIXES, exceptionResolver);
    }

    public InternalAuthFilter(String secret, List<String> skippedPrefixes, HandlerExceptionResolver exceptionResolver) {
        // 게이트웨이 DownstreamIdentityFilter.validSecret과 같은 규칙
        if (secret == null || secret.isBlank() || secret.length() < MIN_SECRET_LENGTH) {
            // 기동 로그에 시크릿이 남지 않도록 값은 넣지 않는다
            throw new IllegalStateException("INTERNAL_TOKEN_SECRET은 32자 이상이어야 합니다.");
        }
        this.secret = secret.getBytes(StandardCharsets.UTF_8);
        this.skippedPrefixes = validPrefixes(skippedPrefixes);
        this.exceptionResolver = exceptionResolver;
    }

    // "/"나 빈 값이 들어가면 모든 요청이 검사 없이 지나가므로 기동을 막는다
    private static List<String> validPrefixes(List<String> prefixes) {
        for (String prefix : prefixes) {
            if (prefix == null || !prefix.startsWith("/") || prefix.endsWith("/") || prefix.contains("*")) {
                throw new IllegalStateException(
                        "nirvana.internal-auth.skipped-path-prefixes는 '/'로 시작하고 '/'로 끝나지 않으며 '*'가 없는 경로여야 합니다:" + prefix);
            }
        }
        return List.copyOf(prefixes);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = pathOf(request);
        return skippedPrefixes.stream().anyMatch(prefix -> path.equals(prefix) || path.startsWith(prefix + "/"));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String token = request.getHeader(INTERNAL_TOKEN);
        String userId = request.getHeader(USER_ID);
        String accountType = request.getHeader(ACCOUNT_TYPE);

        // 게이트웨이는 비로그인 요청에 시크릿을 붙이지 않는다(결정 34).
        if (!isInternalRequest(request) && token == null && userId == null && accountType == null) {
            chain.doFilter(request, response);
            return;
        }

        // 일반 equals는 일치하는 앞부분 길이에 따라 응답 시간이 달라져 시크릿을 추측할 단서가 된다
        if (token == null || !MessageDigest.isEqual(secret, token.getBytes(StandardCharsets.UTF_8))) {
            respondInvalidToken(request, response, token == null ? "시크릿 없음" : "시크릿 불일치");
            return;
        }

        if (userId != null || accountType != null) {
            Optional<CurrentAccount> account = findAccount(userId, accountType, request.getHeader(SESSION_ID));
            if (account.isEmpty()) {
                respondInvalidToken(request, response, "신원 헤더 누락 또는 형식 오류");
                return;
            }
            request.setAttribute(CurrentAccount.ATTRIBUTE, account.get());
        }
        request.setAttribute(VERIFIED_INTERNAL_TOKEN, Boolean.TRUE);
        chain.doFilter(request, response);
    }

    static boolean hasVerifiedToken(HttpServletRequest request) {
        return Boolean.TRUE.equals(request.getAttribute(VERIFIED_INTERNAL_TOKEN));
    }

    static boolean isInternalRequest(HttpServletRequest request) {
        return INTERNAL_PATH.matches(RequestPath.parse(request.getRequestURI(), request.getContextPath())
                .pathWithinApplication());
    }

    static boolean isInternalMapping(String pattern) {
        return pattern.equals("/internal") || pattern.startsWith("/internal/");
    }

    // 게이트웨이는 두 헤더를 항상 함께, 정해진 형식으로 보낸다. 어긋나면 게이트웨이가 보낸 값이 아니다.
    // X-User-Id는 8-4-4-4-12 UUID 표기만 받는다(대소문자 무관). UUID.fromString은 "1-1-1-1-1" 같은 축약도 받아서 다시 비교한다.
    // X-Account-Type은 enum 이름 그대로(대문자)만 받는다
    // X-Session-Id는 선택 값이라 형식이 틀려도 막지 않고 null로 둔다
    private static Optional<CurrentAccount> findAccount(String userId, String accountType, String sessionId) {
        if (userId == null || accountType == null) {
            return Optional.empty();
        }
        Optional<UUID> id = parseUuid(userId);
        if (id.isEmpty()) {
            return Optional.empty();
        }
        try {
            return Optional.of(new CurrentAccount(id.get(), AccountType.valueOf(accountType),
                    parseUuid(sessionId).orElse(null)));
        } catch (IllegalArgumentException exception) {
            return Optional.empty();
        }
    }

    private static Optional<UUID> parseUuid(String value) {
        if (value == null) {
            return Optional.empty();
        }
        try {
            UUID uuid = UUID.fromString(value);
            return uuid.toString().equalsIgnoreCase(value) ? Optional.of(uuid) : Optional.empty();
        } catch (IllegalArgumentException exception) {
            return Optional.empty();
        }
    }

    private static String pathOf(HttpServletRequest request) {
        return request.getRequestURI().substring(request.getContextPath().length());
    }

    // 필터는 @RestControllerAdvice 밖에서 실행되므로, 서비스 공통 오류 형식과 traceId를 쓰려면 직접 넘긴다
    // 게이트웨이와 서비스의 시크릿이 어긋나면 로그인 요청이 전부 401이 되므로 원인을 남긴다. 헤더 값은 남기지 않는다
    private void respondInvalidToken(HttpServletRequest request, HttpServletResponse response, String cause)
            throws IOException {
        logger.warn("내부 인증 실패: " + cause + " (" + request.getMethod() + " " + pathOf(request) + ")");
        var exception = new InternalAuthException(InternalAuthException.Reason.INVALID_INTERNAL_TOKEN);
        if (exceptionResolver.resolveException(request, response, null, exception) == null) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
        }
    }
}
