package com.scamgraph;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableAsync;

@SpringBootApplication
@EnableAsync
public class ScamGraphApplication {
    public static void main(String[] args) {
        SpringApplication.run(ScamGraphApplication.class, args);
    }
}
