package com.nirvana.internalauth;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * 시크릿은 모든 서비스 공통 환경변수 {@code INTERNAL_TOKEN_SECRET}으로 받는다(결정 34). 여기에는 두지 않는다.
 *
 * @param skippedPathPrefixes 필터가 헤더를 보지 않는 경로. 헬스체크와, 게이트웨이 Swagger가 시크릿 없이 가져가는 문서 경로다.
 *                            springdoc 경로를 바꾼 서비스는 {@code nirvana.internal-auth.skipped-path-prefixes}로 덮어쓴다
 */
@ConfigurationProperties("nirvana.internal-auth")
public record InternalAuthProperties(
        @DefaultValue({"/actuator", "/v3/api-docs", "/swagger-ui"}) List<String> skippedPathPrefixes) {
}
