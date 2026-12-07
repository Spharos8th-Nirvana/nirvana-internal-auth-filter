package com.nirvana.internalauth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.List;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication.Type;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.context.annotation.Bean;
import org.springframework.core.MethodParameter;
import org.springframework.core.Ordered;
import org.springframework.web.bind.support.WebDataBinderFactory;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.method.support.ModelAndViewContainer;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * 의존성만 추가하면 서블릿 앱에 등록된다(META-INF/spring/...AutoConfiguration.imports).
 * 서비스 패키지 밖이라 component scan으로는 찾지 못하는데, 등록이 빠지면 시크릿 검사·접근 정책 검사가 모두 빠지고
 * CurrentAccount가 쿼리 파라미터로 만들어진다. 그래서 @Import로 켜는 방식 대신 자동 설정을 쓴다
 */
@AutoConfiguration
@ConditionalOnWebApplication(type = Type.SERVLET)
@EnableConfigurationProperties(InternalAuthProperties.class)
public class InternalAuthConfiguration implements WebMvcConfigurer {

    private final EndpointAccessPolicyResolver policies = new EndpointAccessPolicyResolver();

    @Bean
    SmartInitializingSingleton endpointAccessPolicyValidator(
            @Qualifier("requestMappingHandlerMapping") ObjectProvider<RequestMappingHandlerMapping> mappings) {
        return () -> new EndpointAccessPolicyValidator(mappings.getObject(), policies).afterSingletonsInstantiated();
    }

    @Bean
    FilterRegistrationBean<InternalAuthFilter> internalAuthFilter(
            @Value("${INTERNAL_TOKEN_SECRET:}") String secret,
            InternalAuthProperties properties,
            @Qualifier("handlerExceptionResolver") HandlerExceptionResolver exceptionResolver) {
        var registration = new FilterRegistrationBean<>(
                new InternalAuthFilter(secret, properties.skippedPathPrefixes(), exceptionResolver));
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
        registry.addInterceptor(new AccountTypeInterceptor(policies));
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

        private final EndpointAccessPolicyResolver policies;

        AccountTypeInterceptor(EndpointAccessPolicyResolver policies) {
            this.policies = policies;
        }

        @Override
        public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
            if (!(handler instanceof HandlerMethod method) || EndpointAccessPolicyValidator.isFrameworkHandler(method)) {
                return true;
            }
            Object pattern = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
            boolean internal = InternalAuthFilter.isInternalRequest(request)
                    || (pattern != null && InternalAuthFilter.isInternalMapping(pattern.toString()));
            if (internal && !InternalAuthFilter.hasVerifiedToken(request)) {
                throw new InternalAuthException(InternalAuthException.Reason.INVALID_INTERNAL_TOKEN);
            }

            var policy = policies.resolve(method);
            if (policy.access() == EndpointAccessPolicyResolver.Access.UNDECLARED) {
                if (internal) {
                    return true;
                }
                throw new InternalAuthException(InternalAuthException.Reason.UNAUTHORIZED);
            }
            if (policy.access() == EndpointAccessPolicyResolver.Access.PUBLIC) {
                return true;
            }
            if (!(request.getAttribute(CurrentAccount.ATTRIBUTE) instanceof CurrentAccount account)) {
                throw new InternalAuthException(InternalAuthException.Reason.UNAUTHORIZED);
            }
            if (!policy.accountTypes().contains(account.accountType())) {
                throw new InternalAuthException(InternalAuthException.Reason.FORBIDDEN);
            }
            return true;
        }
    }
}
