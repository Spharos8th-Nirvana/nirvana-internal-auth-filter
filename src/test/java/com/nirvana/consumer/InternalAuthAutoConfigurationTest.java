package com.nirvana.consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.nirvana.internalauth.AccountType;
import com.nirvana.internalauth.CurrentAccount;
import com.nirvana.internalauth.InternalAuthConfiguration;
import com.nirvana.internalauth.InternalAuthException;
import com.nirvana.internalauth.RequireAccountType;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.http.ResponseEntity;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * 라이브러리를 의존성으로 받은 서비스 흉내. 패키지가 com.nirvana.internalauth 밖이라
 * component scan으로는 설정을 찾지 못하고, 자동 설정 등록 파일로만 켜진다.
 */
@SpringBootTest(
        classes = {InternalAuthAutoConfigurationTest.ConsumerApplication.class,
                InternalAuthAutoConfigurationTest.MeController.class,
                InternalAuthAutoConfigurationTest.ConsumerExceptionHandler.class},
        properties = "INTERNAL_TOKEN_SECRET=" + InternalAuthAutoConfigurationTest.SECRET)
@AutoConfigureMockMvc
class InternalAuthAutoConfigurationTest {

    static final String SECRET = "test-internal-secret-0123456789-abcdef";
    static final String USER = "11111111-1111-1111-1111-111111111111";

    @Autowired
    ApplicationContext context;

    @Autowired
    MockMvc mvc;

    @Test
    void registersWithoutComponentScan() {
        assertThat(context.getBeansOfType(InternalAuthConfiguration.class)).hasSize(1);
        assertThat(context.containsBean("internalAuthFilter")).isTrue();
    }

    @Test
    void checksSecretAndAccountType() throws Exception {
        mvc.perform(get("/api/v1/me").header("X-User-Id", USER).header("X-Account-Type", "USER"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_INTERNAL_TOKEN"));
        mvc.perform(get("/api/v1/me").header("X-Internal-Token", SECRET)
                        .header("X-User-Id", USER).header("X-Account-Type", "USER"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accountId").value(USER));
    }

    @Test
    void doesNotBuildAccountFromQueryParameters() throws Exception {
        mvc.perform(get("/api/v1/me").param("accountId", USER).param("accountType", "ADMIN"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    }

    @Test
    void skipsNonWebApplication() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(InternalAuthConfiguration.class))
                .run(context -> assertThat(context).doesNotHaveBean(InternalAuthConfiguration.class));
    }

    @SpringBootApplication
    static class ConsumerApplication {
    }

    @RestController
    static class MeController {

        @RequireAccountType(AccountType.USER)
        @GetMapping("/api/v1/me")
        CurrentAccount me(CurrentAccount account) {
            return account;
        }
    }

    @RestControllerAdvice
    static class ConsumerExceptionHandler {

        @ExceptionHandler(InternalAuthException.class)
        ResponseEntity<Map<String, String>> internalAuth(InternalAuthException exception) {
            int status = exception.reason() == InternalAuthException.Reason.FORBIDDEN ? 403 : 401;
            return ResponseEntity.status(status).body(Map.of("code", exception.reason().name()));
        }
    }
}
