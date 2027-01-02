<?php
function decodePayload(string $raw): array {
    $data = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
    return is_array($data) ? $data : [];
}
