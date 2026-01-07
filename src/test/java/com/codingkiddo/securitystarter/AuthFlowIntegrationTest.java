package com.codingkiddo.securitystarter;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("local")
class AuthFlowIntegrationTest {

    @Autowired MockMvc mvc;

    // Boot 4 default (Jackson 3)
    private final tools.jackson.databind.ObjectMapper json =
            tools.jackson.databind.json.JsonMapper.builder().build();

    @Test
    void login_withBadPassword_returns401() throws Exception {
        mvc.perform(
                        post("/auth/login").contentType(APPLICATION_JSON).content(loginJson("alice", "wrong")))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void login_and_call_me_works() throws Exception {
        String access = loginAndGetAccessToken("alice", "password");

        mvc.perform(get("/api/me").header("Authorization", "Bearer " + access))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("alice"))
                .andExpect(jsonPath("$.tenant_id").value("t1"))
                .andExpect(jsonPath("$.authorities").isArray());
    }

    @Test
    void admin_endpoint_requiresRoleAdmin() throws Exception {
        String aliceAccess = loginAndGetAccessToken("alice", "password");
        mvc.perform(get("/api/admin/stats").header("Authorization", "Bearer " + aliceAccess))
                .andExpect(status().isForbidden());

        String adminAccess = loginAndGetAccessToken("admin", "password");
        mvc.perform(get("/api/admin/stats").header("Authorization", "Bearer " + adminAccess))
                .andExpect(status().isOk());
    }

    @Test
    void tenant_access_enforced() throws Exception {
        String aliceAccess = loginAndGetAccessToken("alice", "password");

        mvc.perform(get("/api/tenant/t1/devices").header("Authorization", "Bearer " + aliceAccess))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantId").value("t1"));

        mvc.perform(get("/api/tenant/t2/devices").header("Authorization", "Bearer " + aliceAccess))
                .andExpect(status().isForbidden());

        String adminAccess = loginAndGetAccessToken("admin", "password");
        mvc.perform(get("/api/tenant/t2/devices").header("Authorization", "Bearer " + adminAccess))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantId").value("t2"));
    }

    @Test
    void refresh_rotates_refreshToken_and_oldToken_becomesInvalid() throws Exception {
        MvcResult login =
                mvc.perform(
                                post("/auth/login")
                                        .contentType(APPLICATION_JSON)
                                        .content(loginJson("alice", "password")))
                        .andExpect(status().isOk())
                        .andReturn();

        Map<?, ?> tokens = json.readValue(login.getResponse().getContentAsByteArray(), Map.class);
        String refresh1 = (String) tokens.get("refreshToken");
        assertThat(refresh1).isNotBlank();

        MvcResult refresh =
                mvc.perform(
                                post("/auth/refresh").contentType(APPLICATION_JSON).content(refreshJson(refresh1)))
                        .andExpect(status().isOk())
                        .andReturn();

        Map<?, ?> tokens2 = json.readValue(refresh.getResponse().getContentAsByteArray(), Map.class);
        String refresh2 = (String) tokens2.get("refreshToken");

        assertThat(refresh2).isNotBlank();
        assertThat(refresh2).isNotEqualTo(refresh1);

        mvc.perform(post("/auth/refresh").contentType(APPLICATION_JSON).content(refreshJson(refresh1)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void logout_revokes_refreshToken() throws Exception {
        MvcResult login =
                mvc.perform(
                                post("/auth/login")
                                        .contentType(APPLICATION_JSON)
                                        .content(loginJson("alice", "password")))
                        .andExpect(status().isOk())
                        .andReturn();

        Map<?, ?> tokens = json.readValue(login.getResponse().getContentAsByteArray(), Map.class);
        String refresh = (String) tokens.get("refreshToken");

        mvc.perform(post("/auth/logout").contentType(APPLICATION_JSON).content(refreshJson(refresh)))
                .andExpect(status().isNoContent());

        mvc.perform(post("/auth/refresh").contentType(APPLICATION_JSON).content(refreshJson(refresh)))
                .andExpect(status().isUnauthorized());
    }

    private String loginAndGetAccessToken(String username, String password) throws Exception {
        MvcResult res =
                mvc.perform(
                                post("/auth/login")
                                        .contentType(APPLICATION_JSON)
                                        .content(loginJson(username, password)))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.accessToken").isString())
                        .andReturn();

        Map<?, ?> tokens = json.readValue(res.getResponse().getContentAsByteArray(), Map.class);
        return (String) tokens.get("accessToken");
    }

    private String loginJson(String username, String password) throws Exception {
        return json.writeValueAsString(Map.of("username", username, "password", password));
    }

    private String refreshJson(String refreshToken) throws Exception {
        return json.writeValueAsString(Map.of("refreshToken", refreshToken));
    }
}
