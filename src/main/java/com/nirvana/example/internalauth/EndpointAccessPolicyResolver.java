package com.nirvana.example.internalauth;

import java.lang.reflect.AnnotatedElement;
import java.util.List;
import org.springframework.core.BridgeMethodResolver;
import org.springframework.core.annotation.MergedAnnotations;
import org.springframework.core.annotation.MergedAnnotations.SearchStrategy;
import org.springframework.web.method.HandlerMethod;

final class EndpointAccessPolicyResolver {

    enum Access {
        PUBLIC, PROTECTED, UNDECLARED
    }

    record Policy(Access access, List<AccountType> accountTypes) {
    }

    Policy resolve(HandlerMethod handler) {
        Policy methodPolicy = resolveDeclaration(BridgeMethodResolver.findBridgedMethod(handler.getMethod()));
        Policy classPolicy = resolveDeclaration(handler.getBeanType());
        return methodPolicy.access() == Access.UNDECLARED ? classPolicy : methodPolicy;
    }

    private Policy resolveDeclaration(AnnotatedElement element) {
        var annotations = MergedAnnotations.from(element, SearchStrategy.TYPE_HIERARCHY);
        var publicAccess = annotations.get(PublicAccess.class);
        var required = annotations.get(RequireAccountType.class);

        if (publicAccess.isPresent() && required.isPresent()
                && publicAccess.getAggregateIndex() == required.getAggregateIndex()) {
            throw new IllegalStateException("@PublicAccess and @RequireAccountType conflict on " + element);
        }
        if (required.isPresent() && required.synthesize().value().length == 0) {
            throw new IllegalStateException("@RequireAccountType must declare account types on " + element);
        }
        if (publicAccess.isPresent()
                && (!required.isPresent() || publicAccess.getAggregateIndex() < required.getAggregateIndex())) {
            return new Policy(Access.PUBLIC, List.of());
        }
        if (required.isPresent()) {
            return new Policy(Access.PROTECTED, List.of(required.synthesize().value()));
        }
        return new Policy(Access.UNDECLARED, List.of());
    }
}
