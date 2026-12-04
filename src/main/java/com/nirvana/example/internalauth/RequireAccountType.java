package com.nirvana.example.internalauth;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * 계정 유형만 보는 1차 제한이다. RBAC 규칙상 사찰별 업무 권한은 JWT 역할만으로 판단하지 않으므로
 * "이 사찰의 OWNER인가", "내 예약인가"는 서비스 로직에서 대상 자원으로 따로 검증한다.
 */
@Target({ElementType.TYPE, ElementType.METHOD})
@Retention(RetentionPolicy.RUNTIME)
public @interface RequireAccountType {

    AccountType[] value();
}
