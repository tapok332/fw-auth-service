package kh.karazin.foodwise.auth.adapter.out.messaging;

import kh.karazin.foodwise.auth.application.port.out.UserEventPublisher;
import kh.karazin.foodwise.auth.domain.UserId;
import kh.karazin.foodwise.common.event.EventTopics;
import kh.karazin.foodwise.common.event.payload.UserCreatedPayload;
import kh.karazin.foodwise.common.outbox.OutboxPublisher;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * Driven adapter publishing user-lifecycle events through the transactional outbox.
 */
@Component
@RequiredArgsConstructor
class UserEventPublisherAdapter implements UserEventPublisher {

    private final OutboxPublisher outboxPublisher;

    @Override
    public void userCreated(UserId userId, String email, String name) {
        String id = userId.value().toString();
        var payload = new UserCreatedPayload(id, email, name);
        outboxPublisher.saveEvent(
                EventTopics.USER_CREATED,
                id,
                EventTopics.USER_CREATED,
                payload,
                null);
    }
}
