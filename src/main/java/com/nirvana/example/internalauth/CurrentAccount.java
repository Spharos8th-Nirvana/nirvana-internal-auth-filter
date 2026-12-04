package com.nirvana.example.internalauth;

import java.util.UUID;

/**
 * @param accountId   X-User-Id: 계정 UUID
 * @param accountType X-Account-Type
 * @param sessionId   X-Session-Id: 요청한 브라우저의 로그인 세션(JWT sid). auth의 비밀번호 변경만 쓴다.
 *                    없거나 UUID 형식이 아니면 null이고, 인증 통과 여부에는 영향이 없다
 */
public record CurrentAccount(UUID accountId, AccountType accountType, UUID sessionId) {

    static final String ATTRIBUTE = CurrentAccount.class.getName();
}
