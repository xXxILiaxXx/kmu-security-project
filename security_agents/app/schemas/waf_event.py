from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, Field


class WAFMessageDetails(BaseModel):
    ruleId: Optional[str] = None
    severity: Optional[str] = None
    data: Optional[str] = None
    file: Optional[str] = None
    lineNumber: Optional[str] = None
    tags: List[str] = Field(default_factory=list)


class WAFMessage(BaseModel):
    message: str
    details: WAFMessageDetails = Field(default_factory=WAFMessageDetails)


class WAFRequest(BaseModel):
    method: str
    http_version: Optional[Union[float, str]] = None
    uri: str
    headers: Dict[str, Any] = Field(default_factory=dict)


class WAFResponse(BaseModel):
    body: Optional[str] = None
    http_code: int
    headers: Dict[str, Any] = Field(default_factory=dict)


class WAFProducer(BaseModel):
    modsecurity: Optional[str] = None
    connector: Optional[str] = None
    secrules_engine: Optional[str] = None
    components: List[str] = Field(default_factory=list)


class WAFTransaction(BaseModel):
    client_ip: str
    time_stamp: str
    server_id: Optional[str] = None
    client_port: Optional[int] = None
    host_ip: Optional[str] = None
    host_port: Optional[int] = None
    unique_id: Optional[str] = None
    request: WAFRequest
    response: WAFResponse
    producer: Optional[WAFProducer] = None
    messages: List[WAFMessage] = Field(default_factory=list)


class WAFEvent(BaseModel):
    transaction: WAFTransaction