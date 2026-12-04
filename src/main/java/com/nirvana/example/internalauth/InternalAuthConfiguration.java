package com.nirvana.example.internalauth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Arrays;
import java.util.List;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.MethodParameter;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.web.bind.support.WebDataBinderFactory;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.method.support.ModelAndViewContainer;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration(proxyBeanMethods = false)
public class InternalAuthConfiguration implements WebMvcConfigurer {

    @Bean
    FilterRegistrationBean<InternalAuthFilter> internalAuthFilter(
            @Value("${INTERNAL_TOKEN_SECRET:}") String secret,
            @Qualifier("handlerExceptionResolver") HandlerExceptionResolver exceptionResolver) {
        var registration = new FilterRegistrationBean<>(new InternalAuthFilter(secret, exceptionResolver));
        // 관측 필터(traceId) 다음에 실행해야 필터에서 막힌 응답에도 traceId가 들어간다
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 100);
        return registration;
    }

    @Override
    public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
        resolvers.add(new LoginAccountResolver());
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new AccountTypeInterceptor());
    }

    static class LoginAccountResolver implements HandlerMethodArgumentResolver {

        // 애너테이션이 아니라 타입으로 잡는다. @LoginAccount를 빠뜨리면 스프링 기본 처리가
        // CurrentAccount(record)를 쿼리 파라미터(?accountId=...&accountType=ADMIN)로 만들어 위조할 수 있다
        @Override
        public boolean supportsParameter(MethodParameter parameter) {
            return CurrentAccount.class.equals(parameter.getParameterType());
        }

        @Override
        public Object resolveArgument(MethodParameter parameter, ModelAndViewContainer mavContainer,
                NativeWebRequest webRequest, WebDataBinderFactory binderFactory) {
            LoginAccount login = parameter.getParameterAnnotation(LoginAccount.class);
            boolean required = login == null || login.required();
            Object account = webRequest.getAttribute(CurrentAccount.ATTRIBUTE, RequestAttributes.SCOPE_REQUEST);
            if (account == null && required) {
                throw new InternalAuthException(InternalAuthException.Reason.UNAUTHORIZED);
            }
            return account;
        }
    }

    static class AccountTypeInterceptor implements HandlerInterceptor {

        @Override
        public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
            if (!(handler instanceof HandlerMethod method)) {
                return true;
            }
            RequireAccountType required = method.getMethodAnnotation(RequireAccountType.class);
            if (required == null) {
                // getAnnotation()은 부모 클래스·인터페이스에 붙인 애너테이션을 못 찾아 제한 없이 통과시킨다
                required = AnnotatedElementUtils.findMergedAnnotation(method.getBeanType(), RequireAccountType.class);
            }
            if (required == null) {
                return true;
            }
            if (!(request.getAttribute(CurrentAccount.ATTRIBUTE) instanceof CurrentAccount account)) {
                throw new InternalAuthException(InternalAuthException.Reason.UNAUTHORIZED);
            }
            if (Arrays.stream(required.value()).noneMatch(type -> type == account.accountType())) {
                throw new InternalAuthException(InternalAuthException.Reason.FORBIDDEN);
            }
            return true;
        }
    }
}
