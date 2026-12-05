package com.nirvana.example.internalauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

class EndpointAccessPolicyValidatorTest {

    private final RequestMappingHandlerMapping mappings = new RequestMappingHandlerMapping();
    private final EndpointAccessPolicyResolver policies = new EndpointAccessPolicyResolver();

    @Test
    void acceptsExplicitPolicy() throws Exception {
        register("/public", "publicApi");

        assertThatCode(new EndpointAccessPolicyValidator(mappings, policies)::afterSingletonsInstantiated)
                .doesNotThrowAnyException();
    }

    @Test
    void reportsMissingAndConflictingPoliciesWithMappingDetails() throws Exception {
        register("/actuator/application", "undeclared");
        register("/conflict", "conflict");
        register("/webhook/payment", "undeclared");

        assertThatThrownBy(new EndpointAccessPolicyValidator(mappings, policies)::afterSingletonsInstantiated)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("SampleController#undeclared [GET] [/actuator/application]")
                .hasMessageContaining("SampleController#undeclared [GET] [/webhook/payment]")
                .hasMessageContaining("Missing @PublicAccess or @RequireAccountType")
                .hasMessageContaining("SampleController#conflict [GET] [/conflict]")
                .hasMessageContaining("@PublicAccess and @RequireAccountType conflict");
    }

    @Test
    void deniesUndeclaredHandlerAtRequestTimeEvenWithAnAccount() throws Exception {
        var interceptor = new InternalAuthConfiguration.AccountTypeInterceptor(policies);
        var handler = new HandlerMethod(new SampleController(), SampleController.class.getMethod("undeclared"));
        var request = new MockHttpServletRequest();
        request.setAttribute(CurrentAccount.ATTRIBUTE,
                new CurrentAccount(UUID.randomUUID(), AccountType.ADMIN, null));

        assertThatThrownBy(() -> interceptor.preHandle(request, new MockHttpServletResponse(), handler))
                .isInstanceOfSatisfying(InternalAuthException.class,
                        exception -> assertThat(exception.reason())
                                .isEqualTo(InternalAuthException.Reason.UNAUTHORIZED));
    }

    @Test
    void acceptsInternalOnlyMappingWithoutUserPolicy() throws Exception {
        register("/internal/application", "undeclared");

        assertThatCode(new EndpointAccessPolicyValidator(mappings, policies)::afterSingletonsInstantiated)
                .doesNotThrowAnyException();
    }

    @Test
    void requiresUserPolicyWhenOneMappingHasBothInternalAndExternalPaths() throws Exception {
        var mapping = RequestMappingInfo.paths("/internal/application", "/external/application")
                .methods(RequestMethod.GET).build();
        mappings.registerMapping(mapping, new SampleController(), SampleController.class.getMethod("undeclared"));

        assertThatThrownBy(new EndpointAccessPolicyValidator(mappings, policies)::afterSingletonsInstantiated)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("/external/application", "Missing @PublicAccess or @RequireAccountType");
    }

    @Test
    void rejectsInternalMappingWhenTheFilterDidNotVerifyTheToken() throws Exception {
        var interceptor = new InternalAuthConfiguration.AccountTypeInterceptor(policies);
        var handler = new HandlerMethod(new SampleController(), SampleController.class.getMethod("undeclared"));
        var request = new MockHttpServletRequest();
        request.setAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE, "/internal/application");
        request.addHeader(InternalAuthFilter.INTERNAL_TOKEN, "unverified");

        assertThatThrownBy(() -> interceptor.preHandle(request, new MockHttpServletResponse(), handler))
                .isInstanceOfSatisfying(InternalAuthException.class,
                        exception -> assertThat(exception.reason())
                                .isEqualTo(InternalAuthException.Reason.INVALID_INTERNAL_TOKEN));
    }

    private void register(String path, String method) throws NoSuchMethodException {
        var mapping = RequestMappingInfo.paths(path).methods(RequestMethod.GET).build();
        mappings.registerMapping(mapping, new SampleController(), SampleController.class.getMethod(method));
    }

    static class SampleController {

        @PublicAccess
        public void publicApi() {
        }

        public void undeclared() {
        }

        @PublicAccess
        @RequireAccountType(AccountType.USER)
        public void conflict() {
        }
    }
}
