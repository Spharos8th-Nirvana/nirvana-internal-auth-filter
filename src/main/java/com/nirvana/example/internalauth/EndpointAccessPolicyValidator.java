package com.nirvana.example.internalauth;

import java.util.ArrayList;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

final class EndpointAccessPolicyValidator implements SmartInitializingSingleton {

    private final RequestMappingHandlerMapping mappings;
    private final EndpointAccessPolicyResolver policies;

    EndpointAccessPolicyValidator(RequestMappingHandlerMapping mappings, EndpointAccessPolicyResolver policies) {
        this.mappings = mappings;
        this.policies = policies;
    }

    @Override
    public void afterSingletonsInstantiated() {
        var violations = new ArrayList<String>();
        mappings.getHandlerMethods().forEach((mapping, handler) -> {
            if (isFrameworkHandler(handler)) {
                return;
            }
            String reason;
            try {
                if (policies.resolve(handler).access() != EndpointAccessPolicyResolver.Access.UNDECLARED
                        || mapping.getPatternValues().stream().allMatch(InternalAuthFilter::isInternalMapping)) {
                    return;
                }
                reason = "Missing @PublicAccess or @RequireAccountType";
            } catch (IllegalStateException exception) {
                reason = exception.getMessage();
            }
            var methods = mapping.getMethodsCondition().getMethods();
            violations.add("%s#%s %s %s: %s".formatted(handler.getBeanType().getName(),
                    handler.getMethod().getName(), methods.isEmpty() ? "ANY" : methods,
                    mapping.getPatternValues(), reason));
        });
        if (!violations.isEmpty()) {
            violations.sort(String::compareTo);
            throw new IllegalStateException("Invalid endpoint access policies:\n" + String.join("\n", violations));
        }
    }

    static boolean isFrameworkHandler(HandlerMethod handler) {
        String type = handler.getBeanType().getName();
        return type.equals("org.springframework.boot.webmvc.autoconfigure.error.BasicErrorController")
                || type.startsWith("org.springframework.boot.actuate.endpoint.web.servlet.")
                || type.startsWith("org.springdoc.webmvc.");
    }
}
