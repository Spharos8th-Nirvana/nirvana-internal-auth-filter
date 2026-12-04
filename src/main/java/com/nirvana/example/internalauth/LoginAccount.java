package com.nirvana.example.internalauth;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

@Target(ElementType.PARAMETER)
@Retention(RetentionPolicy.RUNTIME)
public @interface LoginAccount {

    /** 공개 조회는 비로그인도 받되 로그인 여부에 따라 응답이 달라질 수 있어서 null을 허용하는 선택지를 둔다. */
    boolean required() default true;
}
