#pragma once

#include "aws/Sessions.hpp"

namespace vh::aws {

// Logs the event and hands it to the operator alerts (notifications::OperatorNotificationBus, recipients "alerts").
void alertSessionEvent(const SessionStatus& status, SessionEvent event);

}
