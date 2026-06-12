package kh.karazin.foodwise.auth;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication(scanBasePackages = {"kh.karazin.foodwise.auth", "kh.karazin.foodwise.common"})
@EntityScan(basePackages = {"kh.karazin.foodwise.auth", "kh.karazin.foodwise.common"})
@EnableJpaRepositories(basePackages = {"kh.karazin.foodwise.auth", "kh.karazin.foodwise.common"})
@EnableScheduling
public class AuthApplication {
    public static void main(String[] args) {
        SpringApplication.run(AuthApplication.class, args);
    }
}
