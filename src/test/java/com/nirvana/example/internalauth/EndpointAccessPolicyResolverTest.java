package com.nirvana.example.internalauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.springframework.web.method.HandlerMethod;

class EndpointAccessPolicyResolverTest {

    private final EndpointAccessPolicyResolver resolver = new EndpointAccessPolicyResolver();

    @Test
    void resolvesClassPolicyAndLetsMethodOverrideIt() throws Exception {
        assertThat(resolve(new ProtectedController(), "inherited").accountTypes())
                .containsExactly(AccountType.OPERATOR);
        assertThat(resolve(new ProtectedController(), "open").access())
                .isEqualTo(EndpointAccessPolicyResolver.Access.PUBLIC);
        assertThat(resolve(new PublicController(), "open").access())
                .isEqualTo(EndpointAccessPolicyResolver.Access.PUBLIC);
        assertThat(resolve(new PublicController(), "signedIn").accountTypes())
                .containsExactly(AccountType.USER, AccountType.OPERATOR, AccountType.ADMIN);
    }

    @Test
    void resolvesPolicyFromInterfaceMethod() throws Exception {
        assertThat(resolve(new InterfaceController(), "open").access())
                .isEqualTo(EndpointAccessPolicyResolver.Access.PUBLIC);
    }

    @Test
    void distinguishesUndeclaredPolicy() throws Exception {
        assertThat(resolve(new OtherController(), "undeclared").access())
                .isEqualTo(EndpointAccessPolicyResolver.Access.UNDECLARED);
    }

    @Test
    void rejectsConflictingAnnotationsOnTheSameDeclaration() {
        assertThatThrownBy(() -> resolve(new OtherController(), "conflict"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("conflict");
        assertThatThrownBy(() -> resolve(new ConflictingController(), "open"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("ConflictingController");
    }

    @Test
    void rejectsEmptyAccountTypes() {
        assertThatThrownBy(() -> resolve(new OtherController(), "empty"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("must declare account types");
    }

    private EndpointAccessPolicyResolver.Policy resolve(Object controller, String method) throws Exception {
        return resolver.resolve(new HandlerMethod(controller, controller.getClass().getMethod(method)));
    }

    @RequireAccountType(AccountType.OPERATOR)
    static class ProtectedController {
        public void inherited() {
        }

        @PublicAccess
        public void open() {
        }
    }

    @PublicAccess
    static class PublicController {
        public void open() {
        }

        @RequireAccountType({AccountType.USER, AccountType.OPERATOR, AccountType.ADMIN})
        public void signedIn() {
        }
    }

    interface PublicApi {
        @PublicAccess
        void open();
    }

    static class InterfaceController implements PublicApi {
        @Override
        public void open() {
        }
    }

    static class OtherController {
        public void undeclared() {
        }

        @PublicAccess
        @RequireAccountType(AccountType.USER)
        public void conflict() {
        }

        @RequireAccountType({})
        public void empty() {
        }
    }

    @PublicAccess
    @RequireAccountType(AccountType.USER)
    static class ConflictingController {
        @PublicAccess
        public void open() {
        }
    }
}
