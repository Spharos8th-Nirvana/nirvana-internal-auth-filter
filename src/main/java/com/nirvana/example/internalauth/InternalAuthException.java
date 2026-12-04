package com.nirvana.example.internalauth;

/**
 * 서비스마다 예외 클래스와 ErrorCode가 달라서, 이 파일들은 사유만 알리고
 * 응답 코드는 각 서비스의 GlobalExceptionHandler가 자기 ErrorCode로 정한다.
 */
public class InternalAuthException extends RuntimeException {

    public enum Reason {
        INVALID_INTERNAL_TOKEN,
        UNAUTHORIZED,
        FORBIDDEN
    }

    private final Reason reason;

    public InternalAuthException(Reason reason) {
        super(reason.name());
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
