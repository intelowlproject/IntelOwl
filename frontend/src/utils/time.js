export function processTimeMMSS(value) {
  const totalSeconds = Math.floor(value);
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
}

export function parseScanCheckTime(time) {
  // scan_check_time is in format days:hours:minutes:seconds, we need to convert them to hours
  const [daysAgo, hoursAgo] = time
    .split(":")
    .map((token) => parseInt(token, 10));
  return daysAgo * 24 + hoursAgo;
}
