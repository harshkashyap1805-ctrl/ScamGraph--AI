package com.scamgraph;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

@SpringBootTest
@ActiveProfiles("test")
class ScamGraphApplicationTests {

    @Test
    void contextLoads() {
        // Verifies the Spring application context starts up without errors.
        // All beans (security, Flyway, repositories) must wire correctly.
    }
}
